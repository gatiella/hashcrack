package wordlist

import (
	"fmt"
	"strings"
)

// Generator creates password candidates based on patterns
type Generator struct {
	charset string
	minLen  int
	maxLen  int
}

// NewGenerator creates a new password generator
func NewGenerator(charset string, minLen, maxLen int) *Generator {
	return &Generator{
		charset: charset,
		minLen:  minLen,
		maxLen:  maxLen,
	}
}

// Charset constants
const (
	CharsetLowercase = "abcdefghijklmnopqrstuvwxyz"
	CharsetUppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	CharsetDigits    = "0123456789"
	CharsetSpecial   = "!@#$%^&*()-_=+[]{}|;:,.<>?"
	CharsetAll       = CharsetLowercase + CharsetUppercase + CharsetDigits + CharsetSpecial
)

// GenerateBruteForce generates all possible combinations (use with caution!)
func (g *Generator) GenerateBruteForce(callback func(string) bool) {
	for length := g.minLen; length <= g.maxLen; length++ {
		g.generateCombinations("", length, callback)
	}
}

// generateCombinations recursively generates combinations
func (g *Generator) generateCombinations(prefix string, length int, callback func(string) bool) bool {
	if length == 0 {
		return callback(prefix)
	}
	
	for _, char := range g.charset {
		if !g.generateCombinations(prefix+string(char), length-1, callback) {
			return false
		}
	}
	
	return true
}

// GenerateYearPatterns generates common year-based patterns
func GenerateYearPatterns(word string, startYear, endYear int) []string {
	patterns := []string{}
	
	for year := startYear; year <= endYear; year++ {
		yearStr := fmt.Sprintf("%d", year)
		patterns = append(patterns,
			word+yearStr,
			yearStr+word,
			word+yearStr[2:], // Last 2 digits
			yearStr[2:]+word,
		)
	}
	
	return patterns
}

// GenerateNumberPatterns generates common number patterns
func GenerateNumberPatterns(word string) []string {
	patterns := []string{}
	
	// Single digits
	for i := 0; i <= 9; i++ {
		patterns = append(patterns, fmt.Sprintf("%s%d", word, i))
		patterns = append(patterns, fmt.Sprintf("%d%s", i, word))
	}
	
	// Common number sequences
	commonNumbers := []string{
		"123", "1234", "12345", "123456",
		"321", "4321", "54321",
		"000", "111", "222",
		"01", "10", "99",
	}
	
	for _, num := range commonNumbers {
		patterns = append(patterns, word+num)
		patterns = append(patterns, num+word)
	}
	
	return patterns
}

// GenerateSpecialPatterns generates patterns with special characters
func GenerateSpecialPatterns(word string) []string {
	patterns := []string{}
	specialChars := []string{"!", "@", "#", "$", "%", "^", "&", "*", "_", "-", "+", "="}
	
	for _, char := range specialChars {
		patterns = append(patterns,
			word+char,
			char+word,
			word+char+char,
		)
	}
	
	return patterns
}

// GenerateDatePatterns generates common date patterns
func GenerateDatePatterns(word string) []string {
	patterns := []string{}
	
	// Common date formats
	months := []string{"01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12"}
	days := []string{"01", "15", "31"}
	
	for _, month := range months {
		for _, day := range days {
			patterns = append(patterns,
				word+month+day,
				word+day+month,
			)
		}
	}
	
	return patterns
}

// GenerateCombinedPatterns generates patterns combining multiple strategies
func GenerateCombinedPatterns(word string) []string {
	patterns := []string{}
	
	// Capitalize + numbers
	capWord := strings.Title(strings.ToLower(word))
	for i := 0; i <= 99; i++ {
		patterns = append(patterns, fmt.Sprintf("%s%d", capWord, i))
	}
	
	// Word + year + special
	currentYear := 2025
	for year := currentYear - 10; year <= currentYear; year++ {
		patterns = append(patterns,
			fmt.Sprintf("%s%d!", capWord, year),
			fmt.Sprintf("%s%d@", capWord, year),
			fmt.Sprintf("%s%d#", capWord, year),
		)
	}
	
	// Common password patterns
	patterns = append(patterns,
		capWord+"123",
		capWord+"123!",
		capWord+"@123",
		capWord+"2024",
		capWord+"2025",
		capWord+"!@#",
		word+"123456",
		word+"password",
	)
	
	return patterns
}

// GenerateKeyboardPatterns generates keyboard walk patterns
func GenerateKeyboardPatterns() []string {
	return []string{
		"qwerty", "qwertyuiop",
		"asdfgh", "asdfghjkl",
		"zxcvbn", "zxcvbnm",
		"1qaz2wsx",
		"qazwsx",
		"12345", "123456", "1234567", "12345678",
		"!qaz@wsx",
	}
}

// GenerateCommonPasswords returns a list of common passwords
func GenerateCommonPasswords() []string {
	return []string{
		"password", "Password", "PASSWORD",
		"password1", "Password1", "password123",
		"admin", "Admin", "admin123",
		"root", "Root", "root123",
		"letmein", "welcome", "Welcome",
		"qwerty", "Qwerty", "qwerty123",
		"123456", "12345678", "123456789",
		"abc123", "Abc123",
		"monkey", "dragon", "master",
		"sunshine", "princess", "starwars",
		"football", "baseball", "soccer",
		"shadow", "master", "michael",
		"password!", "password@", "password#",
		"Welcome1", "Welcome!", "Welcome123",
	}
}

// GenerateFromPattern generates passwords from a pattern
// Pattern syntax:
//   ?l = lowercase letter
//   ?u = uppercase letter
//   ?d = digit
//   ?s = special character
//   ?a = any character
func GenerateFromPattern(pattern string, callback func(string) bool) {
	generatePatternRecursive(pattern, "", 0, callback)
}

func generatePatternRecursive(pattern, current string, pos int, callback func(string) bool) bool {
	if pos >= len(pattern) {
		return callback(current)
	}
	
	if pattern[pos] == '?' && pos+1 < len(pattern) {
		// Pattern character
		switch pattern[pos+1] {
		case 'l':
			for _, c := range CharsetLowercase {
				if !generatePatternRecursive(pattern, current+string(c), pos+2, callback) {
					return false
				}
			}
		case 'u':
			for _, c := range CharsetUppercase {
				if !generatePatternRecursive(pattern, current+string(c), pos+2, callback) {
					return false
				}
			}
		case 'd':
			for _, c := range CharsetDigits {
				if !generatePatternRecursive(pattern, current+string(c), pos+2, callback) {
					return false
				}
			}
		case 's':
			for _, c := range CharsetSpecial {
				if !generatePatternRecursive(pattern, current+string(c), pos+2, callback) {
					return false
				}
			}
		case 'a':
			for _, c := range CharsetAll {
				if !generatePatternRecursive(pattern, current+string(c), pos+2, callback) {
					return false
				}
			}
		}
		return true
	}
	
	// Regular character
	return generatePatternRecursive(pattern, current+string(pattern[pos]), pos+1, callback)
}

// EstimatePatternSize estimates the number of combinations for a pattern
func EstimatePatternSize(pattern string) int64 {
	var size int64 = 1
	
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '?' && i+1 < len(pattern) {
			switch pattern[i+1] {
			case 'l':
				size *= int64(len(CharsetLowercase))
			case 'u':
				size *= int64(len(CharsetUppercase))
			case 'd':
				size *= int64(len(CharsetDigits))
			case 's':
				size *= int64(len(CharsetSpecial))
			case 'a':
				size *= int64(len(CharsetAll))
			}
			i++ // Skip next character
		}
	}
	
	return size
}