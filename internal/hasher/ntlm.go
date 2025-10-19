package hasher

import (
	"encoding/hex"
	"strings"
	"unicode/utf16"
	"golang.org/x/crypto/md4"
)

// NTLMHasher implements NTLM hashing (used in Windows)
type NTLMHasher struct{}

// NewNTLMHasher creates a new NTLM hasher
func NewNTLMHasher() *NTLMHasher {
	return &NTLMHasher{}
}

// Hash generates an NTLM hash from plaintext
func (h *NTLMHasher) Hash(plaintext string) (string, error) {
	// Convert to UTF-16LE
	utf16le := utf16.Encode([]rune(plaintext))
	utf16bytes := make([]byte, len(utf16le)*2)
	for i, v := range utf16le {
		utf16bytes[i*2] = byte(v)
		utf16bytes[i*2+1] = byte(v >> 8)
	}
	
	// MD4 hash
	hasher := md4.New()
	hasher.Write(utf16bytes)
	hashBytes := hasher.Sum(nil)
	
	return strings.ToUpper(hex.EncodeToString(hashBytes)), nil
}

// Verify compares plaintext against an NTLM hash
func (h *NTLMHasher) Verify(plaintext, hash string) (bool, error) {
	computed, err := h.Hash(plaintext)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(computed, strings.TrimSpace(hash)), nil
}

// Type returns the hash type
func (h *NTLMHasher) Type() HashType {
	return NTLMType
}

// IsValid checks if a hash string is valid NTLM format (32 hex chars)
func (h *NTLMHasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	return len(hash) == 32 && isHex(hash)
}