package worker

import (
	"context"
	"fmt"
	"sync"
	"time"
	
	"github.com/gatiella/hashcrack/internal/hasher"
	"github.com/gatiella/hashcrack/internal/rules"
	"github.com/gatiella/hashcrack/internal/wordlist"
)

// Cracker handles the password cracking logic
type Cracker struct {
	hasher       hasher.Hasher
	targetHash   string
	pool         *Pool
	rulesEngine  *rules.Engine
	
	// Results
	foundMutex   sync.RWMutex
	foundPasswords map[string]string // hash -> password
	
	// Configuration
	useRules     bool
	verbose      bool
}

// CrackerConfig holds configuration for the cracker
type CrackerConfig struct {
	HashType     hasher.HashType
	TargetHash   string
	Workers      int
	QueueSize    int
	UseRules     bool
	RulesFile    string
	Verbose      bool
}

// NewCracker creates a new password cracker
func NewCracker(config CrackerConfig) (*Cracker, error) {
	// Create hasher
	h, err := hasher.Factory(config.HashType)
	if err != nil {
		return nil, fmt.Errorf("failed to create hasher: %w", err)
	}
	
	// Create rules engine
	rulesEngine := rules.NewEngine()
	if config.RulesFile != "" {
		if err := rulesEngine.LoadRulesFromFile(config.RulesFile); err != nil {
			return nil, fmt.Errorf("failed to load rules: %w", err)
		}
	}
	
	cracker := &Cracker{
		hasher:         h,
		targetHash:     config.TargetHash,
		rulesEngine:    rulesEngine,
		foundPasswords: make(map[string]string),
		useRules:       config.UseRules,
		verbose:        config.Verbose,
	}
	
	// Create worker pool
	cracker.pool = NewPool(config.Workers, config.QueueSize, cracker.workerFunc)
	
	return cracker, nil
}

// workerFunc is the worker function that tests passwords
func (c *Cracker) workerFunc(ctx context.Context, job Job) Result {
	start := time.Now()
	
	result := Result{
		Job:      job,
		Found:    false,
		Duration: 0,
	}
	
	// Check if context is cancelled
	select {
	case <-ctx.Done():
		result.Error = ctx.Err()
		return result
	default:
	}
	
	// Test the password
	matched, err := c.hasher.Verify(job.Password, c.targetHash)
	if err != nil {
		result.Error = err
		result.Duration = time.Since(start)
		return result
	}
	
	if matched {
		result.Found = true
		result.Hash = c.targetHash
		
		// Store found password
		c.foundMutex.Lock()
		c.foundPasswords[c.targetHash] = job.Password
		c.foundMutex.Unlock()
		
		if c.verbose {
			fmt.Printf("[+] Found: %s -> %s\n", c.targetHash, job.Password)
		}
	}
	
	result.Duration = time.Since(start)
	return result
}

// Start starts the cracker
func (c *Cracker) Start() {
	c.pool.Start()
}

// CrackWithWordlist cracks passwords using a wordlist
func (c *Cracker) CrackWithWordlist(wordlistPath string) error {
	reader, err := wordlist.NewReader(wordlistPath)
	if err != nil {
		return fmt.Errorf("failed to open wordlist: %w", err)
	}
	defer reader.Close()
	
	jobID := int64(0)
	
	// Read wordlist and submit jobs
	return reader.ReadWithCallback(func(word string) bool {
		// Check if already found
		if c.IsFound() {
			return false // Stop reading
		}
		
		if c.useRules {
			// Apply rules and submit each variation
			c.rulesEngine.ApplyWithCallback(word, func(variation string) {
				jobID++
				c.pool.Submit(Job{
					ID:       jobID,
					Password: variation,
				})
			})
		} else {
			// Submit word as-is
			jobID++
			c.pool.Submit(Job{
				ID:       jobID,
				Password: word,
			})
		}
		
		return true // Continue reading
	})
}

// CrackWithWords cracks passwords using a list of words
func (c *Cracker) CrackWithWords(words []string) {
	jobID := int64(0)
	
	for _, word := range words {
		// Check if already found
		if c.IsFound() {
			break
		}
		
		if c.useRules {
			// Apply rules
			c.rulesEngine.ApplyWithCallback(word, func(variation string) {
				jobID++
				c.pool.Submit(Job{
					ID:       jobID,
					Password: variation,
				})
			})
		} else {
			jobID++
			c.pool.Submit(Job{
				ID:       jobID,
				Password: word,
			})
		}
	}
}

// CrackWithPattern cracks passwords using a pattern
func (c *Cracker) CrackWithPattern(pattern string) error {
	jobID := int64(0)
	
	wordlist.GenerateFromPattern(pattern, func(password string) bool {
		// Check if already found
		if c.IsFound() {
			return false
		}
		
		jobID++
		c.pool.Submit(Job{
			ID:       jobID,
			Password: password,
		})
		
		return true
	})
	
	return nil
}

// Stop stops the cracker gracefully
func (c *Cracker) Stop() {
	c.pool.Stop()
}

// Cancel cancels the cracker immediately
func (c *Cracker) Cancel() {
	c.pool.Cancel()
}

// IsFound checks if the password has been found
func (c *Cracker) IsFound() bool {
	c.foundMutex.RLock()
	defer c.foundMutex.RUnlock()
	return len(c.foundPasswords) > 0
}

// GetFoundPassword returns the found password if any
func (c *Cracker) GetFoundPassword() (string, bool) {
	c.foundMutex.RLock()
	defer c.foundMutex.RUnlock()
	
	if password, ok := c.foundPasswords[c.targetHash]; ok {
		return password, true
	}
	return "", false
}

// Results returns the result channel
func (c *Cracker) Results() <-chan Result {
	return c.pool.Results()
}

// Stats returns cracker statistics
func (c *Cracker) Stats() CrackerStats {
	poolStats := c.pool.Stats()
	
	return CrackerStats{
		PoolStats:      poolStats,
		TargetHash:     c.targetHash,
		HashType:       string(c.hasher.Type()),
		Found:          c.IsFound(),
		UsingRules:     c.useRules,
		TotalRules:     len(c.rulesEngine.GetRules()),
	}
}

// CrackerStats contains cracker statistics
type CrackerStats struct {
	PoolStats
	TargetHash string
	HashType   string
	Found      bool
	UsingRules bool
	TotalRules int
}

// String returns a string representation of stats
func (cs CrackerStats) String() string {
	status := "Not Found"
	if cs.Found {
		status = "FOUND!"
	}
	
	return fmt.Sprintf(
		"Status: %s | Hash: %s | Type: %s | Tested: %d | Rate: %.2f/s | Elapsed: %s | Workers: %d",
		status,
		cs.TargetHash[:16]+"...",
		cs.HashType,
		cs.Processed,
		cs.Rate,
		cs.Elapsed.Round(time.Second),
		cs.Workers,
	)
}