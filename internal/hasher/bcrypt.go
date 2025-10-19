package hasher

import (
	"strings"
	"golang.org/x/crypto/bcrypt"
)

// BCryptHasher implements BCrypt hashing
type BCryptHasher struct {
	cost int
}

// NewBCryptHasher creates a new BCrypt hasher
func NewBCryptHasher() *BCryptHasher {
	return &BCryptHasher{
		cost: bcrypt.DefaultCost,
	}
}

// Hash generates a BCrypt hash from plaintext
func (h *BCryptHasher) Hash(plaintext string) (string, error) {
	hashBytes, err := bcrypt.GenerateFromPassword([]byte(plaintext), h.cost)
	if err != nil {
		return "", err
	}
	return string(hashBytes), nil
}

// Verify compares plaintext against a BCrypt hash
func (h *BCryptHasher) Verify(plaintext, hash string) (bool, error) {
	err := bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(hash)), []byte(plaintext))
	if err != nil {
		if err == bcrypt.ErrMismatchedHashAndPassword {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Type returns the hash type
func (h *BCryptHasher) Type() HashType {
	return BCryptType
}

// IsValid checks if a hash string is valid BCrypt format
func (h *BCryptHasher) IsValid(hash string) bool {
	hash = strings.TrimSpace(hash)
	// BCrypt hashes start with $2a$, $2b$, or $2y$
	return strings.HasPrefix(hash, "$2a$") || 
	       strings.HasPrefix(hash, "$2b$") || 
	       strings.HasPrefix(hash, "$2y$")
}