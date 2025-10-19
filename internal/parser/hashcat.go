package parser

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	
	"github.com/gatiella/hashcrack/internal/hasher"
)

// HashcatParser parses Hashcat format files
// Format: hash or username:hash
type HashcatParser struct{}

// NewHashcatParser creates a new Hashcat parser
func NewHashcatParser() *HashcatParser {
	return &HashcatParser{}
}

// Parse parses a Hashcat format file
func (p *HashcatParser) Parse(filepath string) ([]Credential, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()
	
	var credentials []Credential
	scanner := bufio.NewScanner(file)
	lineNum := 0
	
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		
		// Parse line
		cred, err := p.parseLine(line, lineNum)
		if err != nil {
			// Skip invalid lines but log error
			continue
		}
		
		credentials = append(credentials, cred)
	}
	
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}
	
	return credentials, nil
}

// parseLine parses a single line from the hashcat file
func (p *HashcatParser) parseLine(line string, lineNum int) (Credential, error) {
	parts := strings.Split(line, ":")
	
	var username, hash string
	
	switch len(parts) {
	case 1:
		// Just hash
		hash = strings.TrimSpace(parts[0])
		username = ""
	case 2:
		// username:hash
		username = strings.TrimSpace(parts[0])
		hash = strings.TrimSpace(parts[1])
	default:
		// More complex format (e.g., username:hash:salt)
		username = strings.TrimSpace(parts[0])
		hash = strings.TrimSpace(parts[1])
	}
	
	// Detect hash type
	hashType, err := hasher.DetectHashType(hash)
	if err != nil {
		return Credential{}, fmt.Errorf("line %d: %w", lineNum, err)
	}
	
	return Credential{
		Username: username,
		Hash:     hash,
		HashType: hashType,
		Source:   fmt.Sprintf("line %d", lineNum),
		Protocol: "hashcat",
		Extra:    map[string]string{},
	}, nil
}

// Type returns the parser type
func (p *HashcatParser) Type() string {
	return "hashcat"
}

// ParseWithType parses hashes with a specific type
func (p *HashcatParser) ParseWithType(filepath string, hashType hasher.HashType) ([]Credential, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()
	
	var credentials []Credential
	scanner := bufio.NewScanner(file)
	lineNum := 0
	
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		
		parts := strings.Split(line, ":")
		var username, hash string
		
		if len(parts) >= 2 {
			username = strings.TrimSpace(parts[0])
			hash = strings.TrimSpace(parts[1])
		} else {
			hash = strings.TrimSpace(parts[0])
		}
		
		credentials = append(credentials, Credential{
			Username: username,
			Hash:     hash,
			HashType: hashType,
			Source:   fmt.Sprintf("line %d", lineNum),
			Protocol: "hashcat",
			Extra:    map[string]string{},
		})
	}
	
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}
	
	return credentials, nil
}