package parser

import (
	"fmt"
	
	"github.com/gatiella/hashcrack/internal/hasher"
)

// Credential represents extracted credentials
type Credential struct {
	Username string
	Password string
	Hash     string
	HashType hasher.HashType
	Source   string
	Protocol string
	Extra    map[string]string
}

// Parser defines the interface for parsing different formats
type Parser interface {
	Parse(filepath string) ([]Credential, error)
	Type() string
}

// ParseResult contains parsing results
type ParseResult struct {
	Credentials []Credential
	Errors      []error
	Stats       map[string]interface{}
}

// Factory creates a parser based on file type
func Factory(parserType string) (Parser, error) {
	switch parserType {
	case "pcap":
		return NewPCAPParser(), nil
	case "hashcat":
		return NewHashcatParser(), nil
	case "shadow":
		return NewShadowParser(), nil
	case "hash":
		return NewHashParser(), nil
	default:
		return nil, fmt.Errorf("unsupported parser type: %s", parserType)
	}
}

// DetectFileType attempts to detect the file type
func DetectFileType(filepath string) (string, error) {
	// Check file extension and magic bytes
	// This is a simplified version
	ext := filepath[len(filepath)-4:]
	
	switch ext {
	case "pcap", ".cap", "pcng":
		return "pcap", nil
	case ".txt":
		// Could be hashcat format, shadow file, or plain hashes
		return "hash", nil
	default:
		return "", fmt.Errorf("could not detect file type")
	}
}

// HashParser is a simple parser for hash files
type HashParser struct{}

// NewHashParser creates a new hash parser
func NewHashParser() *HashParser {
	return &HashParser{}
}

// Parse parses a simple hash file (one hash per line)
func (p *HashParser) Parse(filepath string) ([]Credential, error) {
	// Implementation will read file line by line
	// and create credentials from hashes
	return nil, fmt.Errorf("not implemented yet")
}

// Type returns the parser type
func (p *HashParser) Type() string {
	return "hash"
}