package parser

import (
	"encoding/base64"
	"fmt"
	"strings"
	
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// PCAPParser parses PCAP files for credentials
type PCAPParser struct {
	protocols []string
}

// NewPCAPParser creates a new PCAP parser
func NewPCAPParser() *PCAPParser {
	return &PCAPParser{
		protocols: []string{"http", "ftp", "telnet", "smtp", "pop3", "imap"},
	}
}

// Parse parses a PCAP file and extracts credentials
func (p *PCAPParser) Parse(filepath string) ([]Credential, error) {
	handle, err := pcap.OpenOffline(filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open pcap file: %w", err)
	}
	defer handle.Close()
	
	var credentials []Credential
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetNum := 0
	
	for packet := range packetSource.Packets() {
		packetNum++
		
		// Extract credentials from different protocols
		if creds := p.extractHTTP(packet, packetNum); creds != nil {
			credentials = append(credentials, creds...)
		}
		
		if creds := p.extractFTP(packet, packetNum); creds != nil {
			credentials = append(credentials, creds...)
		}
		
		if creds := p.extractTelnet(packet, packetNum); creds != nil {
			credentials = append(credentials, creds...)
		}
	}
	
	return credentials, nil
}

// extractHTTP extracts HTTP Basic Auth credentials
func (p *PCAPParser) extractHTTP(packet gopacket.Packet, packetNum int) []Credential {
	var credentials []Credential
	
	// Get application layer
	appLayer := packet.ApplicationLayer()
	if appLayer == nil {
		return nil
	}
	
	payload := string(appLayer.Payload())
	
	// Look for HTTP Authorization header
	if strings.Contains(payload, "Authorization: Basic ") {
		lines := strings.Split(payload, "\r\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "Authorization: Basic ") {
				encoded := strings.TrimPrefix(line, "Authorization: Basic ")
				encoded = strings.TrimSpace(encoded)
				
				// Decode base64
				decoded, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					continue
				}
				
				// Format is username:password
				parts := strings.SplitN(string(decoded), ":", 2)
				if len(parts) == 2 {
					credentials = append(credentials, Credential{
						Username: parts[0],
						Password: parts[1],
						Source:   fmt.Sprintf("packet %d", packetNum),
						Protocol: "HTTP",
						Extra: map[string]string{
							"auth_type": "Basic",
						},
					})
				}
			}
		}
	}
	
	// Look for POST data with credentials
	if strings.Contains(payload, "POST ") && 
	   (strings.Contains(payload, "username=") || strings.Contains(payload, "password=")) {
		// Extract form data
		username, password := p.extractFormCredentials(payload)
		if username != "" && password != "" {
			credentials = append(credentials, Credential{
				Username: username,
				Password: password,
				Source:   fmt.Sprintf("packet %d", packetNum),
				Protocol: "HTTP-POST",
				Extra:    map[string]string{},
			})
		}
	}
	
	return credentials
}

// extractFTP extracts FTP credentials
func (p *PCAPParser) extractFTP(packet gopacket.Packet, packetNum int) []Credential {
	var credentials []Credential
	
	appLayer := packet.ApplicationLayer()
	if appLayer == nil {
		return nil
	}
	
	payload := string(appLayer.Payload())
	
	// Look for FTP USER and PASS commands
	lines := strings.Split(payload, "\r\n")
	var username string
	
	for _, line := range lines {
		line = strings.TrimSpace(line)
		
		if strings.HasPrefix(line, "USER ") {
			username = strings.TrimPrefix(line, "USER ")
		}
		
		if strings.HasPrefix(line, "PASS ") && username != "" {
			password := strings.TrimPrefix(line, "PASS ")
			credentials = append(credentials, Credential{
				Username: username,
				Password: password,
				Source:   fmt.Sprintf("packet %d", packetNum),
				Protocol: "FTP",
				Extra:    map[string]string{},
			})
			username = "" // Reset
		}
	}
	
	return credentials
}

// extractTelnet extracts Telnet credentials (simplified)
func (p *PCAPParser) extractTelnet(packet gopacket.Packet, packetNum int) []Credential {
	// Telnet credential extraction is complex due to protocol negotiation
	// This is a simplified version
	appLayer := packet.ApplicationLayer()
	if appLayer == nil {
		return nil
	}
	
	// Check if it's a telnet packet (port 23)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		if tcp.SrcPort == 23 || tcp.DstPort == 23 {
			// Extract credentials if login prompt is detected
			// This would need more sophisticated parsing
		}
	}
	
	return nil
}

// extractFormCredentials extracts credentials from HTTP form data
func (p *PCAPParser) extractFormCredentials(payload string) (string, string) {
	var username, password string
	
	// Split by & for form parameters
	parts := strings.Split(payload, "&")
	for _, part := range parts {
		if strings.Contains(part, "=") {
			kv := strings.SplitN(part, "=", 2)
			key := strings.ToLower(kv[0])
			value := kv[1]
			
			// Common username field names
			if key == "username" || key == "user" || key == "email" || key == "login" {
				username = value
			}
			
			// Common password field names
			if key == "password" || key == "pass" || key == "pwd" {
				password = value
			}
		}
	}
	
	return username, password
}

// Type returns the parser type
func (p *PCAPParser) Type() string {
	return "pcap"
}

// SetProtocols sets which protocols to extract
func (p *PCAPParser) SetProtocols(protocols []string) {
	p.protocols = protocols
}

// GetStats returns parsing statistics
func (p *PCAPParser) GetStats(filepath string) (map[string]interface{}, error) {
	handle, err := pcap.OpenOffline(filepath)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	
	stats := map[string]interface{}{
		"total_packets": 0,
		"protocols":     make(map[string]int),
	}
	
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	
	for packet := range packetSource.Packets() {
		stats["total_packets"] = stats["total_packets"].(int) + 1
		
		// Count by protocol
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			stats["protocols"].(map[string]int)["TCP"]++
		}
		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			stats["protocols"].(map[string]int)["UDP"]++
		}
	}
	
	return stats, nil
}