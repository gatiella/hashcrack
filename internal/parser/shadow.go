package parser

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	
	"github.com/gatiella/hashcrack/internal/hasher"
)

// ShadowParser parses Linux /etc/shadow files
// Format: username:hash:lastchanged:min:max:warn:inactive:expire:reserved
type ShadowParser struct{}

// NewShadowParser creates a new shadow file parser
func NewShadowParser() *ShadowParser {
	return &ShadowParser{}
}

// Parse parses a Linux shadow file
func (p *ShadowParser) Parse(filepath string) ([]Credential, error) {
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
			// Skip invalid lines but continue
			continue
		}
		
		credentials = append(credentials, cred)
	}
	
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}
	
	return credentials, nil
}

// parseLine parses a single line from shadow file
func (p *ShadowParser) parseLine(line string, lineNum int) (Credential, error) {
	parts := strings.Split(line, ":")
	
	if len(parts) < 2 {
		return Credential{}, fmt.Errorf("invalid shadow format at line %d", lineNum)
	}
	
	username := parts[0]
	hashField := parts[1]
	
	// Skip locked accounts and accounts without passwords
	if hashField == "*" || hashField == "!" || hashField == "!!" || hashField == "" {
		return Credential{}, fmt.Errorf("account locked or no password at line %d", lineNum)
	}
	
	// Detect hash type from shadow format
	hashType := p.detectShadowHashType(hashField)
	
	return Credential{
		Username: username,
		Hash:     hashField,
		HashType: hashType,
		Source:   fmt.Sprintf("line %d", lineNum),
		Protocol: "shadow",
		Extra: map[string]string{
			"full_line": line,
		},
	}, nil
}

// detectShadowHashType detects hash type from shadow password field
func (p *ShadowParser) detectShadowHashType(hashField string) hasher.HashType {
	// Shadow format: $id$salt$hash
	if !strings.HasPrefix(hashField, "$") {
		return hasher.MD5Type // DES or old format
	}
	
	parts := strings.Split(hashField, "$")
	if len(parts) < 3 {
		return hasher.MD5Type
	}
	
	// Check algorithm ID
	switch parts[1] {
	case "1":
		return hasher.MD5Type
	case "2", "2a", "2b", "2y":
		return hasher.BCryptType
	case "5":
		return hasher.SHA256Type
	case "6":
		return hasher.SHA512Type
	default:
		return hasher.MD5Type
	}
}

// Type returns the parser type
func (p *ShadowParser) Type() string {
	return "shadow"
}