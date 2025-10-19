package hasher

import (
	"crypto/md5"
	"encoding/hex"
	"strings"
)

// MD5Hasher implements MD5 hashing
type MD5Hasher struct{}

// NewMD5Hasher creates a new MD5 hasher
func NewMD5Hasher() *MD5Hasher {
	return &MD5Hasher{}
}

// Hash generates an MD5 hash from plaintext
func (h *MD5Hasher) Hash(plaintext string) (string, error) {
	hasher := md5.New()
	hasher.Write([]byte(plaintext))
	hashBytes := hasher.Sum(nil)
	return hex.EncodeToString(hashBytes), nil
}

// Verify compares plaintext against an MD5 hash
func (h *MD5Hasher) Verify(plaintext, hash string) (bool, error) {
	computed, err := h.Hash(plaintext)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(computed, strings.TrimSpace(hash)), nil
}

// Type returns the hash type
func (h *MD5Hasher) Type() HashType {
	return MD5Type
}

// IsValid checks if a hash string is valid MD5 format
func (h *MD5Hasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	return len(hash) == 32 && isHex(hash)
}