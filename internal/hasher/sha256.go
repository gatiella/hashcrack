package hasher

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"strings"
)

// SHA256Hasher implements SHA256 hashing
type SHA256Hasher struct{}

// NewSHA256Hasher creates a new SHA256 hasher
func NewSHA256Hasher() *SHA256Hasher {
	return &SHA256Hasher{}
}

// Hash generates a SHA256 hash from plaintext
func (h *SHA256Hasher) Hash(plaintext string) (string, error) {
	hasher := sha256.New()
	hasher.Write([]byte(plaintext))
	hashBytes := hasher.Sum(nil)
	return hex.EncodeToString(hashBytes), nil
}

// Verify compares plaintext against a SHA256 hash
func (h *SHA256Hasher) Verify(plaintext, hash string) (bool, error) {
	computed, err := h.Hash(plaintext)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(computed, strings.TrimSpace(hash)), nil
}

// Type returns the hash type
func (h *SHA256Hasher) Type() HashType {
	return SHA256Type
}

// IsValid checks if a hash string is valid SHA256 format
func (h *SHA256Hasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	return len(hash) == 64 && isHex(hash)
}

// SHA512Hasher implements SHA512 hashing
type SHA512Hasher struct{}

// NewSHA512Hasher creates a new SHA512 hasher
func NewSHA512Hasher() *SHA512Hasher {
	return &SHA512Hasher{}
}

// Hash generates a SHA512 hash from plaintext
func (h *SHA512Hasher) Hash(plaintext string) (string, error) {
	hasher := sha512.New()
	hasher.Write([]byte(plaintext))
	hashBytes := hasher.Sum(nil)
	return hex.EncodeToString(hashBytes), nil
}

// Verify compares plaintext against a SHA512 hash
func (h *SHA512Hasher) Verify(plaintext, hash string) (bool, error) {
	computed, err := h.Hash(plaintext)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(computed, strings.TrimSpace(hash)), nil
}

// Type returns the hash type
func (h *SHA512Hasher) Type() HashType {
	return SHA512Type
}

// IsValid checks if a hash string is valid SHA512 format
func (h *SHA512Hasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	return len(hash) == 128 && isHex(hash)
}