package capture

import (
	"encoding/base64"
	"net/url"
	"strings"
)

// HTTPCredential represents HTTP credentials
type HTTPCredential struct {
	Username string
	Password string
	AuthType string
	URL      string
	Method   string
}

// ExtractHTTPBasicAuth extracts HTTP Basic Authentication credentials
func ExtractHTTPBasicAuth(authHeader string) (*HTTPCredential, error) {
	if !strings.HasPrefix(authHeader, "Basic ") {
		return nil, nil
	}
	
	encoded := strings.TrimPrefix(authHeader, "Basic ")
	encoded = strings.TrimSpace(encoded)
	
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return nil, nil
	}
	
	return &HTTPCredential{
		Username: parts[0],
		Password: parts[1],
		AuthType: "Basic",
	}, nil
}

// ExtractHTTPFormData extracts credentials from HTTP form data
func ExtractHTTPFormData(body string) (*HTTPCredential, error) {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil, err
	}
	
	cred := &HTTPCredential{
		AuthType: "Form",
	}
	
	// Common username field names
	usernameFields := []string{"username", "user", "email", "login", "userid", "account"}
	for _, field := range usernameFields {
		if val := values.Get(field); val != "" {
			cred.Username = val
			break
		}
	}
	
	// Common password field names
	passwordFields := []string{"password", "pass", "pwd", "passwd"}
	for _, field := range passwordFields {
		if val := values.Get(field); val != "" {
			cred.Password = val
			break
		}
	}
	
	if cred.Username != "" && cred.Password != "" {
		return cred, nil
	}
	
	return nil, nil
}

// ParseHTTPRequest parses an HTTP request for credentials
func ParseHTTPRequest(request string) (*HTTPCredential, error) {
	lines := strings.Split(request, "\r\n")
	if len(lines) == 0 {
		return nil, nil
	}
	
	// Parse request line
	requestLine := strings.Split(lines[0], " ")
	if len(requestLine) < 3 {
		return nil, nil
	}
	
	method := requestLine[0]
	urlPath := requestLine[1]
	
	cred := &HTTPCredential{
		Method: method,
		URL:    urlPath,
	}
	
	// Parse headers
	bodyStart := -1
	for i, line := range lines {
		if line == "" {
			bodyStart = i + 1
			break
		}
		
		// Check for Authorization header
		if strings.HasPrefix(line, "Authorization: ") {
			authHeader := strings.TrimPrefix(line, "Authorization: ")
			if extracted, _ := ExtractHTTPBasicAuth(authHeader); extracted != nil {
				extracted.Method = method
				extracted.URL = urlPath
				return extracted, nil
			}
		}
	}
	
	// Parse body for POST requests
	if method == "POST" && bodyStart > 0 && bodyStart < len(lines) {
		body := strings.Join(lines[bodyStart:], "\r\n")
		if extracted, _ := ExtractHTTPFormData(body); extracted != nil {
			extracted.Method = method
			extracted.URL = urlPath
			return extracted, nil
		}
	}
	
	return nil, nil
}

// ExtractHTTPDigestAuth extracts HTTP Digest Authentication parameters
func ExtractHTTPDigestAuth(authHeader string) map[string]string {
	if !strings.HasPrefix(authHeader, "Digest ") {
		return nil
	}
	
	params := make(map[string]string)
	digest := strings.TrimPrefix(authHeader, "Digest ")
	
	// Parse digest parameters
	parts := strings.Split(digest, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if kv := strings.SplitN(part, "=", 2); len(kv) == 2 {
			key := strings.TrimSpace(kv[0])
			value := strings.Trim(strings.TrimSpace(kv[1]), "\"")
			params[key] = value
		}
	}
	
	return params
}