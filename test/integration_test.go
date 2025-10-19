package test

import (
	"os"
	"testing"
	"time"

	"github.com/gatiella/hashcrack/internal/hasher"
	"github.com/gatiella/hashcrack/internal/rules"
	"github.com/gatiella/hashcrack/internal/worker"
	"github.com/gatiella/hashcrack/internal/wordlist"
)

func TestHasherMD5(t *testing.T) {
	h := hasher.NewMD5Hasher()
	
	// Test hashing
	hash, err := h.Hash("password")
	if err != nil {
		t.Fatalf("Failed to hash: %v", err)
	}
	
	expected := "5f4dcc3b5aa765d61d8327deb882cf99"
	if hash != expected {
		t.Errorf("Expected %s, got %s", expected, hash)
	}
	
	// Test verification
	matched, err := h.Verify("password", hash)
	if err != nil {
		t.Fatalf("Failed to verify: %v", err)
	}
	
	if !matched {
		t.Error("Password should match hash")
	}
	
	// Test non-match
	matched, err = h.Verify("wrongpassword", hash)
	if err != nil {
		t.Fatalf("Failed to verify: %v", err)
	}
	
	if matched {
		t.Error("Wrong password should not match")
	}
}

func TestHasherSHA256(t *testing.T) {
	h := hasher.NewSHA256Hasher()
	
	hash, err := h.Hash("test123")
	if err != nil {
		t.Fatalf("Failed to hash: %v", err)
	}
	
	expected := "ecd71870d1963316a97e3ac3408c9835ad8cf0f3c1bc703527c30265534f75ae"
	if hash != expected {
		t.Errorf("Expected %s, got %s", expected, hash)
	}
}

func TestHashDetection(t *testing.T) {
	tests := []struct {
		hash     string
		expected hasher.HashType
	}{
		{"5f4dcc3b5aa765d61d8327deb882cf99", hasher.MD5Type},
		{"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", hasher.SHA1Type},
		{"5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", hasher.SHA256Type},
		{"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", hasher.BCryptType},
	}
	
	for _, tt := range tests {
		detected, err := hasher.DetectHashType(tt.hash)
		if err != nil {
			t.Errorf("Failed to detect hash type for %s: %v", tt.hash[:16], err)
			continue
		}
		
		if detected != tt.expected {
			t.Errorf("Expected %s, got %s for hash %s", tt.expected, detected, tt.hash[:16])
		}
	}
}

func TestRulesEngine(t *testing.T) {
	engine := rules.NewEngine()
	
	// Test basic rules
	word := "password"
	variations := engine.Apply(word)
	
	if len(variations) == 0 {
		t.Error("Should generate variations")
	}
	
	// Check for expected variations
	expectedVariations := map[string]bool{
		"password":  true,
		"Password":  true,
		"PASSWORD":  true,
		"password1": true,
		"Password1": true,
		"p4ssw0rd":  true, // Leet speak
	}
	
	found := make(map[string]bool)
	for _, v := range variations {
		if expectedVariations[v] {
			found[v] = true
		}
	}
	
	if len(found) < 3 {
		t.Errorf("Expected at least 3 common variations, found %d", len(found))
	}
}

func TestRuleTransformer(t *testing.T) {
	transformer := rules.NewTransformer()
	
	tests := []struct {
		word     string
		rule     *rules.Rule
		expected string
	}{
		{"password", &rules.Rule{Type: rules.RuleLowercase}, "password"},
		{"password", &rules.Rule{Type: rules.RuleUppercase}, "PASSWORD"},
		{"password", &rules.Rule{Type: rules.RuleCapitalize}, "Password"},
		{"password", &rules.Rule{Type: rules.RuleReverse}, "drowssap"},
		{"pass", &rules.Rule{Type: rules.RuleDuplicate}, "passpass"},
		{"password", &rules.Rule{Type: rules.RuleAppend, Params: []string{"1"}}, "password1"},
		{"password", &rules.Rule{Type: rules.RulePrepend, Params: []string{"1"}}, "1password"},
	}
	
	for _, tt := range tests {
		result := transformer.Transform(tt.word, tt.rule)
		if result != tt.expected {
			t.Errorf("Transform(%s, %v) = %s, expected %s", 
				tt.word, tt.rule.Type, result, tt.expected)
		}
	}
}

func TestLeetSpeak(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"password", "p4ssw0rd"},
		{"elite", "3l1t3"},
		{"test", "t3st"},
		{"leet", "l33t"},
	}
	
	for _, tt := range tests {
		result := rules.ApplyLeetSpeak(tt.input)
		if result != tt.expected {
			t.Errorf("LeetSpeak(%s) = %s, expected %s", tt.input, result, tt.expected)
		}
	}
}

func TestWordlistReader(t *testing.T) {
	// Create temporary wordlist file
	content := "password\ntest123\nadmin\nroot\n"
	tmpfile, err := os.CreateTemp("", "wordlist-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())
	
	if _, err := tmpfile.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	tmpfile.Close()
	
	// Test reader
	reader, err := wordlist.NewReader(tmpfile.Name())
	if err != nil {
		t.Fatalf("Failed to create reader: %v", err)
	}
	defer reader.Close()
	
	words, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to read words: %v", err)
	}
	
	if len(words) != 4 {
		t.Errorf("Expected 4 words, got %d", len(words))
	}
	
	expectedWords := []string{"password", "test123", "admin", "root"}
	for i, word := range words {
		if word != expectedWords[i] {
			t.Errorf("Word %d: expected %s, got %s", i, expectedWords[i], word)
		}
	}
}

func TestWorkerPool(t *testing.T) {
	processed := 0
	
	workerFunc := func(ctx worker.Context, job worker.Job) worker.Result {
		processed++
		return worker.Result{
			Job:   job,
			Found: false,
		}
	}
	
	pool := worker.NewPool(2, 10, workerFunc)
	pool.Start()
	
	// Submit jobs
	for i := 0; i < 5; i++ {
		pool.Submit(worker.Job{
			ID:       int64(i),
			Password: "test",
		})
	}
	
	// Wait a bit for processing
	time.Sleep(100 * time.Millisecond)
	
	pool.Stop()
	
	if processed != 5 {
		t.Errorf("Expected 5 processed jobs, got %d", processed)
	}
}

func TestCrackerIntegration(t *testing.T) {
	// Create test wordlist
	tmpfile, err := os.CreateTemp("", "wordlist-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())
	
	words := "wrong1\nwrong2\npassword123\nwrong3\n"
	tmpfile.Write([]byte(words))
	tmpfile.Close()
	
	// Create MD5 hash of "password123"
	h := hasher.NewMD5Hasher()
	targetHash, _ := h.Hash("password123")
	
	// Create cracker
	config := worker.CrackerConfig{
		HashType:   hasher.MD5Type,
		TargetHash: targetHash,
		Workers:    2,
		QueueSize:  10,
		UseRules:   false,
		Verbose:    false,
	}
	
	cracker, err := worker.NewCracker(config)
	if err != nil {
		t.Fatalf("Failed to create cracker: %v", err)
	}
	
	cracker.Start()
	defer cracker.Stop()
	
	// Process results in goroutine
	done := make(chan bool)
	go func() {
		for result := range cracker.Results() {
			if result.Found {
				done <- true
				return
			}
		}
		done <- false
	}()
	
	// Start cracking
	err = cracker.CrackWithWordlist(tmpfile.Name())
	if err != nil {
		t.Fatalf("Cracking failed: %v", err)
	}
	
	// Wait for result with timeout
	select {
	case found := <-done:
		if !found {
			t.Error("Password should have been found")
		}
		
		password, ok := cracker.GetFoundPassword()
		if !ok {
			t.Error("Password should be retrievable")
		}
		
		if password != "password123" {
			t.Errorf("Expected 'password123', got '%s'", password)
		}
	case <-time.After(5 * time.Second):
		t.Error("Timeout waiting for password to be found")
	}
}

func TestPasswordGenerator(t *testing.T) {
	patterns := wordlist.GenerateYearPatterns("test", 2020, 2025)
	
	if len(patterns) == 0 {
		t.Error("Should generate year patterns")
	}
	
	// Check for specific patterns
	expectedPatterns := []string{"test2024", "2024test", "test24", "24test"}
	found := 0
	for _, pattern := range patterns {
		for _, expected := range expectedPatterns {
			if pattern == expected {
				found++
				break
			}
		}
	}
	
	if found < 3 {
		t.Errorf("Expected at least 3 matching patterns, found %d", found)
	}
}

func TestCommonPasswords(t *testing.T) {
	common := wordlist.GenerateCommonPasswords()
	
	if len(common) == 0 {
		t.Error("Should have common passwords")
	}
	
	// Check for some expected entries
	expectedWords := []string{"password", "admin", "123456"}
	found := 0
	for _, word := range common {
		for _, expected := range expectedWords {
			if word == expected {
				found++
				break
			}
		}
	}
	
	if found != len(expectedWords) {
		t.Errorf("Expected all %d common passwords, found %d", len(expectedWords), found)
	}
}

func BenchmarkMD5Hash(b *testing.B) {
	h := hasher.NewMD5Hasher()
	for i := 0; i < b.N; i++ {
		h.Hash("password123")
	}
}

func BenchmarkSHA256Hash(b *testing.B) {
	h := hasher.NewSHA256Hasher()
	for i := 0; i < b.N; i++ {
		h.Hash("password123")
	}
}

func BenchmarkRuleApplication(b *testing.B) {
	engine := rules.NewEngine()
	for i := 0; i < b.N; i++ {
		engine.Apply("password")
	}
}