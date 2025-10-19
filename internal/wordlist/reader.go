package wordlist

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Reader handles reading wordlists from various sources
type Reader struct {
	file     *os.File
	scanner  *bufio.Scanner
	filepath string
	count    int64
}

// NewReader creates a new wordlist reader
func NewReader(filepath string) (*Reader, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open wordlist: %w", err)
	}
	
	reader := &Reader{
		file:     file,
		filepath: filepath,
		count:    0,
	}
	
	// Handle gzip compressed files
	if strings.HasSuffix(filepath, ".gz") {
		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			file.Close()
			return nil, fmt.Errorf("failed to create gzip reader: %w", err)
		}
		reader.scanner = bufio.NewScanner(gzipReader)
	} else {
		reader.scanner = bufio.NewScanner(file)
	}
	
	// Set buffer size for large lines
	buf := make([]byte, 0, 64*1024)
	reader.scanner.Buffer(buf, 1024*1024)
	
	return reader, nil
}

// Next reads the next word from the wordlist
func (r *Reader) Next() (string, bool) {
	if r.scanner.Scan() {
		r.count++
		word := strings.TrimSpace(r.scanner.Text())
		return word, true
	}
	return "", false
}

// ReadAll reads all words from the wordlist
func (r *Reader) ReadAll() ([]string, error) {
	var words []string
	
	for r.scanner.Scan() {
		word := strings.TrimSpace(r.scanner.Text())
		if word != "" {
			words = append(words, word)
		}
		r.count++
	}
	
	if err := r.scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading wordlist: %w", err)
	}
	
	return words, nil
}

// ReadWithCallback reads wordlist and calls callback for each word
func (r *Reader) ReadWithCallback(callback func(string) bool) error {
	for r.scanner.Scan() {
		word := strings.TrimSpace(r.scanner.Text())
		if word == "" {
			continue
		}
		
		r.count++
		
		// If callback returns false, stop reading
		if !callback(word) {
			break
		}
	}
	
	if err := r.scanner.Err(); err != nil {
		return fmt.Errorf("error reading wordlist: %w", err)
	}
	
	return nil
}

// Count returns the number of words read so far
func (r *Reader) Count() int64 {
	return r.count
}

// Close closes the wordlist file
func (r *Reader) Close() error {
	if r.file != nil {
		return r.file.Close()
	}
	return nil
}

// Reset resets the reader to the beginning of the file
func (r *Reader) Reset() error {
	if r.file == nil {
		return fmt.Errorf("file not open")
	}
	
	// Seek to beginning
	_, err := r.file.Seek(0, io.SeekStart)
	if err != nil {
		return fmt.Errorf("failed to reset file: %w", err)
	}
	
	// Recreate scanner
	if strings.HasSuffix(r.filepath, ".gz") {
		gzipReader, err := gzip.NewReader(r.file)
		if err != nil {
			return fmt.Errorf("failed to create gzip reader: %w", err)
		}
		r.scanner = bufio.NewScanner(gzipReader)
	} else {
		r.scanner = bufio.NewScanner(r.file)
	}
	
	buf := make([]byte, 0, 64*1024)
	r.scanner.Buffer(buf, 1024*1024)
	
	r.count = 0
	return nil
}

// GetStats returns statistics about the wordlist
func (r *Reader) GetStats() map[string]interface{} {
	stats := map[string]interface{}{
		"filepath":      r.filepath,
		"words_read":    r.count,
		"is_compressed": strings.HasSuffix(r.filepath, ".gz"),
	}
	
	// Try to get file size
	if fileInfo, err := r.file.Stat(); err == nil {
		stats["file_size"] = fileInfo.Size()
		stats["filename"] = fileInfo.Name()
	}
	
	return stats
}

// MultiReader handles multiple wordlist files
type MultiReader struct {
	filepaths []string
	current   int
	reader    *Reader
}

// NewMultiReader creates a new multi-wordlist reader
func NewMultiReader(filepaths []string) *MultiReader {
	return &MultiReader{
		filepaths: filepaths,
		current:   -1,
	}
}

// Next reads the next word from current or next wordlist
func (mr *MultiReader) Next() (string, bool) {
	for {
		// If no current reader, open next file
		if mr.reader == nil {
			mr.current++
			if mr.current >= len(mr.filepaths) {
				return "", false // No more files
			}
			
			reader, err := NewReader(mr.filepaths[mr.current])
			if err != nil {
				// Skip files that can't be opened
				continue
			}
			mr.reader = reader
		}
		
		// Try to read from current reader
		word, ok := mr.reader.Next()
		if ok {
			return word, true
		}
		
		// Current file exhausted, close and move to next
		mr.reader.Close()
		mr.reader = nil
	}
}

// Close closes the current reader
func (mr *MultiReader) Close() error {
	if mr.reader != nil {
		return mr.reader.Close()
	}
	return nil
}

// GetFileSize returns the size of a file
func GetFileSize(filepath string) (int64, error) {
	fileInfo, err := os.Stat(filepath)
	if err != nil {
		return 0, err
	}
	return fileInfo.Size(), nil
}

// CountLines counts the number of lines in a file
func CountLines(filepath string) (int64, error) {
	reader, err := NewReader(filepath)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	
	count := int64(0)
	for _, ok := reader.Next(); ok; _, ok = reader.Next() {
		count++
	}
	
	return count, nil
}

// FindWordlists finds all wordlist files in a directory
func FindWordlists(directory string) ([]string, error) {
	var wordlists []string
	
	err := filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		if !info.IsDir() {
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".txt" || ext == ".lst" || ext == ".gz" {
				wordlists = append(wordlists, path)
			}
		}
		
		return nil
	})
	
	if err != nil {
		return nil, err
	}
	
	return wordlists, nil
}