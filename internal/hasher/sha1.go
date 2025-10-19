package hasher

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

// SHA1Hasher implements SHA1 hashing
type SHA1Hasher struct{}

// NewSHA1Hasher creates a new SHA1 hasher
func NewSHA1Hasher() *SHA1Hasher {
	return &SHA1Hasher{}
}

// Hash generates a SHA1 hash from plaintext
func (h *SHA1Hasher) Hash(plaintext string) (string, error) {
	hasher := sha1.New()
	hasher.Write([]byte(plaintext))
	hashBytes := hasher.Sum(nil)
	return hex.EncodeToString(hashBytes), nil
}

// Verify compares plaintext against a SHA1 hash
func (h *SHA1Hasher) Verify(plaintext, hash string) (bool, error) {
	computed, err := h.Hash(plaintext)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(computed, strings.TrimSpace(hash)), nil
}

// Type returns the hash type
func (h *SHA1Hasher) Type() HashType {
	return SHA1Type
}

// IsValid checks if a hash string is valid SHA1 format
func (h *SHA1Hasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	return len(hash) == 40 && isHex(hash)
}