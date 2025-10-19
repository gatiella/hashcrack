package capture

import (
	"strings"
)

// FTPCredential represents FTP credentials
type FTPCredential struct {
	Username string
	Password string
	Server   string
}

// ParseFTPTraffic parses FTP traffic for credentials
func ParseFTPTraffic(traffic string) (*FTPCredential, error) {
	lines := strings.Split(traffic, "\r\n")
	
	cred := &FTPCredential{}
	
	for _, line := range lines {
		line = strings.TrimSpace(line)
		
		// USER command
		if strings.HasPrefix(line, "USER ") {
			cred.Username = strings.TrimSpace(strings.TrimPrefix(line, "USER "))
		}
		
		// PASS command
		if strings.HasPrefix(line, "PASS ") {
			cred.Password = strings.TrimSpace(strings.TrimPrefix(line, "PASS "))
		}
	}
	
	if cred.Username != "" && cred.Password != "" {
		return cred, nil
	}
	
	return nil, nil
}

// ExtractFTPCommand extracts FTP commands from traffic
func ExtractFTPCommand(line string) (command, argument string) {
	parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
	if len(parts) == 0 {
		return "", ""
	}
	
	command = strings.ToUpper(parts[0])
	if len(parts) == 2 {
		argument = parts[1]
	}
	
	return command, argument
}

// IsFTPAuthCommand checks if a line contains FTP authentication
func IsFTPAuthCommand(line string) bool {
	upper := strings.ToUpper(strings.TrimSpace(line))
	return strings.HasPrefix(upper, "USER ") || strings.HasPrefix(upper, "PASS ")
}