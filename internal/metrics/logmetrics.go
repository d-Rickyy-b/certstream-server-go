package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"sync"
	"time"
)

type (
	// OperatorLogs is a map of operator names to a list of CT log urls, operated by said operator.
	OperatorLogs map[string][]string
	// OperatorMetric is a map of CT log urls to the number of certs processed by said log.
	OperatorMetric map[string]int64
	// CTMetrics is a map of operator names to a map of CT log urls to the number of certs processed by said log.
	CTMetrics map[string]OperatorMetric
	// CTCertIndex is a map of CT log urls to the last processed certficate index on the said log.
	CTCertIndex map[string]uint64
)

var (
	ProcessedCerts    int64
	ProcessedPrecerts int64
	Metrics           = LogMetrics{metrics: make(CTMetrics), index: make(CTCertIndex)}
)

// LogMetrics is a struct that holds a map of metrics for each CT log grouped by operator.
// Metrics can be accessed and written concurrently through the Get, Set and Inc methods.
type LogMetrics struct {
	mutex   sync.RWMutex
	metrics CTMetrics
	index   CTCertIndex
}

// GetCTMetrics returns a copy of the internal metrics map.
func (m *LogMetrics) GetCTMetrics() CTMetrics {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	// Using maps.copy() does not copy the nested maps.
	// That leads to an issue where simultaneous reads and writes to the same nested map can happen.
	copiedMap := make(CTMetrics)
	for operator, urls := range m.metrics {
		copiedMap[operator] = make(OperatorMetric)
		for url, count := range urls {
			//nolint:modernize
			copiedMap[operator][url] = count
		}
	}

	return copiedMap
}

// OperatorLogMapping returns a map of operator names to a list of CT logs.
func (m *LogMetrics) OperatorLogMapping() OperatorLogs {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	logOperators := make(map[string][]string, len(m.metrics))

	for operator, urls := range m.metrics {
		urlList := make([]string, len(urls))
		counter := 0

		for url := range urls {
			urlList[counter] = url
			counter++
		}

		logOperators[operator] = urlList
	}

	return logOperators
}

// Init initializes the internal metrics map with the given operator names and CT log urls if it doesn't exist yet.
func (m *LogMetrics) Init(operator, url string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// if the operator does not exist, create a new entry
	if _, ok := m.metrics[operator]; !ok {
		m.metrics[operator] = make(OperatorMetric)
	}

	// if the operator exists but the url does not, create a new entry
	if _, ok := m.metrics[operator][url]; !ok {
		m.metrics[operator][url] = 0
	}

	// if url index does not exist, create a new entry
	if _, ok := m.index[url]; !ok {
		m.index[url] = 0
	}

	// Register the metric for this operator and url with Prometheus
	Prometheus.RegisterLog(operator, url)
}

// Get the metric for a given operator and ct url.
func (m *LogMetrics) Get(operator, url string) int64 {
	// Despite this being a getter, we still need to fully lock the mutex because we might modify the map if the requested operator does not exist.
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, ok := m.metrics[operator]; !ok {
		m.metrics[operator] = make(OperatorMetric)
	}

	return m.metrics[operator][url]
}

// Set the metric for a given operator and ct url.
func (m *LogMetrics) Set(operator, url string, value int64) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, ok := m.metrics[operator]; !ok {
		m.metrics[operator] = make(OperatorMetric)
	}

	m.metrics[operator][url] = value
}

// Inc the metric for a given operator and ct url.
func (m *LogMetrics) Inc(operator, url string, index uint64) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, ok := m.metrics[operator]; !ok {
		m.metrics[operator] = make(OperatorMetric)
	}

	m.metrics[operator][url]++

	m.index[url] = index
}

// GetAllCTIndexes returns a copy of the internal CT index map.
func (m *LogMetrics) GetAllCTIndexes() CTCertIndex {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	// make a copy of the index and return it, since map is a reference type
	copyOfIndex := make(CTCertIndex)
	maps.Copy(copyOfIndex, m.index)

	return copyOfIndex
}

// GetCTIndex returns the last cert index processed for a given CT url.
func (m *LogMetrics) GetCTIndex(url string) uint64 {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	index, ok := m.index[url]
	if !ok {
		return 0
	}

	return index
}

// SetCTIndex sets the index for a given CT url.
func (m *LogMetrics) SetCTIndex(url string, index uint64) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	log.Printf("Setting CT index for %s to %d\n", url, index)
	m.index[url] = index
}

// LoadCTIndex loads the last cert index processed for each CT url if it exists.
func (m *LogMetrics) LoadCTIndex(ctIndexFilePath string) {
	log.Println("Loading CT indexes from file: ", ctIndexFilePath)

	m.mutex.Lock()
	defer m.mutex.Unlock()

	// a missing, unreadable, empty or damaged index file means "no saved index" (every log
	// starts at its head), never a panic: with restart: unless-stopped a panic is a crash loop and no stream.
	m.index = make(CTCertIndex)

	bytes, readErr := os.ReadFile(ctIndexFilePath)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			if err := m.createCTIndexFile(ctIndexFilePath); err != nil {
				log.Printf("CT index file '%s' could not be created (%s); starting without saved indexes\n", ctIndexFilePath, err)
			}
		} else {
			log.Printf("CT index file '%s' unreadable (%s); starting without saved indexes\n", ctIndexFilePath, readErr)
		}

		return
	}

	loaded := make(CTCertIndex)
	if jerr := json.Unmarshal(bytes, &loaded); jerr != nil || len(bytes) == 0 || loaded == nil { // "null" leaves a nil map
		bad := ctIndexFilePath + ".bad"
		_ = os.Rename(ctIndexFilePath, bad)
		log.Printf("CT index file '%s' empty or damaged (%v); kept as '%s'; starting without saved indexes\n", ctIndexFilePath, jerr, bad)

		return
	}

	m.index = loaded

	log.Println("Successfully loaded saved CT indexes")
}

func (m *LogMetrics) createCTIndexFile(ctIndexFilePath string) error {
	log.Printf("Specified CT index file does not exist, creating now: '%s'\n", ctIndexFilePath)

	file, createErr := os.Create(ctIndexFilePath)
	if createErr != nil {
		// an error to the caller, not a panic (an unwritable volume must not stop the stream)
		return fmt.Errorf("creating CT index file '%s': %w", ctIndexFilePath, createErr)
	}
	defer file.Close()

	if m.index == nil {
		m.index = make(CTCertIndex)
	}

	bytes, marshalErr := json.Marshal(m.index)
	if marshalErr != nil {
		return fmt.Errorf("failed to marshal index data: %w", marshalErr)
	}

	_, writeErr := file.Write(bytes)
	if writeErr != nil {
		return fmt.Errorf("writing CT index file '%s': %w", ctIndexFilePath, writeErr) // no panic
	}

	return nil
}

// SaveCertIndexesAtInterval saves the index of CTLogs at given intervals.
// We first create a temp file and write the index data to it. Only then do we move the temp file to the actual
// permanent index file. This prevents the last good index file from being clobbered if the program was shutdown/killed
// in-between the write operation.
func (m *LogMetrics) SaveCertIndexesAtInterval(ctx context.Context, interval time.Duration, ctIndexFilePath string) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.SaveCertIndexes(ctIndexFilePath); err != nil {
				log.Printf("Error saving CT indexes at '%s': %s\n", ctIndexFilePath, err)
			}
		}
	}
}

// SaveCertIndexes saves the index of CTLogs to a file.
func (m *LogMetrics) SaveCertIndexes(ctIndexFilePath string) error {
	tempFilePath := ctIndexFilePath + ".tmp"

	// Get the index data
	ctIndex := m.GetAllCTIndexes()

	bytes, cerr := json.MarshalIndent(ctIndex, "", " ")
	if cerr != nil {
		log.Panic(cerr)
	}

	// Store index data in a temp file
	err := storeTempFile(tempFilePath, bytes)
	if err != nil {
		return err
	}

	// Atomically move the temp file to the permanent file
	renameErr := os.Rename(tempFilePath, ctIndexFilePath)
	if renameErr != nil {
		return fmt.Errorf("could not rename CT index temp file: %w", renameErr)
	}

	return nil
}

// storeTempFile stores the passed data in the tempFilePath.
func storeTempFile(tempFilePath string, bytes []byte) error {
	// Save data to a temporary file first
	file, openErr := os.OpenFile(tempFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if openErr != nil {
		return fmt.Errorf("could not save CT index to temporary file: %w", openErr)
	}
	defer file.Close()

	truncateErr := file.Truncate(0)
	if truncateErr != nil {
		return fmt.Errorf("could not save CT index to temporary file: %w", truncateErr)
	}

	// TODO: check for short writes
	_, writeErr := file.Write(bytes)
	if writeErr != nil {
		return fmt.Errorf("could not save CT index to temporary file: %w", writeErr)
	}

	syncErr := file.Sync()
	if syncErr != nil {
		return fmt.Errorf("could not save CT index to temporary file: %w", syncErr)
	}

	return nil
}

// GetProcessedCerts returns the total number of processed certificates.
func GetProcessedCerts() int64 {
	return ProcessedCerts
}

// GetProcessedPrecerts returns the total number of processed precertificates.
func GetProcessedPrecerts() int64 {
	return ProcessedPrecerts
}

// GetCertMetrics returns a copy of the internal metrics map.
func GetCertMetrics() CTMetrics {
	return Metrics.GetCTMetrics()
}

// GetLogOperators returns a map of operator names to a list of CT logs.
func GetLogOperators() map[string][]string {
	return Metrics.OperatorLogMapping()
}
