package rules

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Engine manages and applies transformation rules
type Engine struct {
	rules       []string
	transformer *Transformer
}

// NewEngine creates a new rules engine
func NewEngine() *Engine {
	return &Engine{
		rules:       CommonRules(),
		transformer: NewTransformer(),
	}
}

// LoadRulesFromFile loads rules from a file
func (e *Engine) LoadRulesFromFile(filepath string) error {
	file, err := os.Open(filepath)
	if err != nil {
		return fmt.Errorf("failed to open rules file: %w", err)
	}
	defer file.Close()
	
	var rules []string
	scanner := bufio.NewScanner(file)
	
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, line)
	}
	
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading rules file: %w", err)
	}
	
	e.rules = rules
	return nil
}

// SetRules sets custom rules
func (e *Engine) SetRules(rules []string) {
	e.rules = rules
}

// GetRules returns the current rules
func (e *Engine) GetRules() []string {
	return e.rules
}

// Apply applies all rules to a word and returns all variations
func (e *Engine) Apply(word string) []string {
	variations := make([]string, 0, len(e.rules))
	seen := make(map[string]bool)
	
	for _, ruleStr := range e.rules {
		rules, err := ParseRuleString(ruleStr)
		if err != nil {
			continue
		}
		
		result := e.transformer.TransformMultiple(word, rules)
		
		// Only add unique variations
		if !seen[result] {
			variations = append(variations, result)
			seen[result] = true
		}
	}
	
	return variations
}

// ApplyWithCallback applies rules and calls callback for each variation
func (e *Engine) ApplyWithCallback(word string, callback func(string)) {
	seen := make(map[string]bool)
	
	for _, ruleStr := range e.rules {
		rules, err := ParseRuleString(ruleStr)
		if err != nil {
			continue
		}
		
		result := e.transformer.TransformMultiple(word, rules)
		
		// Only call callback for unique variations
		if !seen[result] {
			callback(result)
			seen[result] = true
		}
	}
}

// ApplySingle applies a single rule string to a word
func (e *Engine) ApplySingle(word string, ruleStr string) (string, error) {
	rules, err := ParseRuleString(ruleStr)
	if err != nil {
		return "", err
	}
	
	return e.transformer.TransformMultiple(word, rules), nil
}

// GenerateCommonVariations generates common password variations
func (e *Engine) GenerateCommonVariations(word string) []string {
	return e.transformer.GenerateVariations(word)
}

// Stats returns statistics about the rules engine
func (e *Engine) Stats() map[string]interface{} {
	return map[string]interface{}{
		"total_rules": len(e.rules),
		"rule_types":  e.countRuleTypes(),
	}
}

// countRuleTypes counts different types of rules
func (e *Engine) countRuleTypes() map[string]int {
	counts := make(map[string]int)
	
	for _, ruleStr := range e.rules {
		if len(ruleStr) > 0 {
			ruleType := string(ruleStr[0])
			counts[ruleType]++
		}
	}
	
	return counts
}

// ValidateRule checks if a rule string is valid
func (e *Engine) ValidateRule(ruleStr string) error {
	_, err := ParseRuleString(ruleStr)
	return err
}