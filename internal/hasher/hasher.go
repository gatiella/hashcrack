package hasher

import (
	"errors"
	"strings"
)

// HashType represents different hash algorithms
type HashType string

const (
	MD5Type    HashType = "md5"
	SHA1Type   HashType = "sha1"
	SHA256Type HashType = "sha256"
	SHA512Type HashType = "sha512"
	BCryptType HashType = "bcrypt"
	NTLMType   HashType = "ntlm"
)

// Hasher defines the interface for all hash implementations
type Hasher interface {
	// Hash generates a hash from plaintext
	Hash(plaintext string) (string, error)
	
	// Verify compares plaintext against a hash
	Verify(plaintext, hash string) (bool, error)
	
	// Type returns the hash type
	Type() HashType
	
	// IsValid checks if a hash string is valid for this type
	IsValid(hash string) bool
}

// Factory creates a hasher based on hash type
func Factory(hashType HashType) (Hasher, error) {
	switch hashType {
	case MD5Type:
		return NewMD5Hasher(), nil
	case SHA1Type:
		return NewSHA1Hasher(), nil
	case SHA256Type:
		return NewSHA256Hasher(), nil
	case SHA512Type:
		return NewSHA512Hasher(), nil
	case BCryptType:
		return NewBCryptHasher(), nil
	case NTLMType:
		return NewNTLMHasher(), nil
	default:
		return nil, errors.New("unsupported hash type: " + string(hashType))
	}
}

// DetectHashType attempts to detect the hash type from the hash string
func DetectHashType(hash string) (HashType, error) {
	hash = strings.TrimSpace(hash)
	
	// BCrypt detection (starts with $2a$, $2b$, $2y$)
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return BCryptType, nil
	}
	
	// Length-based detection
	switch len(hash) {
	case 32:
		// MD5 or NTLM (both 32 hex chars)
		if isHex(hash) {
			return MD5Type, nil // Default to MD5, user can specify NTLM
		}
	case 40:
		// SHA1
		if isHex(hash) {
			return SHA1Type, nil
		}
	case 64:
		// SHA256
		if isHex(hash) {
			return SHA256Type, nil
		}
	case 128:
		// SHA512
		if isHex(hash) {
			return SHA512Type, nil
		}
	}
	
	return "", errors.New("could not detect hash type")
}

// isHex checks if a string contains only hexadecimal characters
func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// NewHasher creates a new hasher with auto-detection
func NewHasher(hash string, forceType ...HashType) (Hasher, error) {
	var hashType HashType
	var err error
	
	if len(forceType) > 0 {
		hashType = forceType[0]
	} else {
		hashType, err = DetectHashType(hash)
		if err != nil {
			return nil, err
		}
	}
	
	return Factory(hashType)
}