package rules

import (
	"strings"
)

// RuleType represents different transformation rules
type RuleType string

const (
	// Basic rules
	RuleNone       RuleType = ":"  // Do nothing
	RuleLowercase  RuleType = "l"  // Lowercase all
	RuleUppercase  RuleType = "u"  // Uppercase all
	RuleCapitalize RuleType = "c"  // Capitalize first letter
	RuleInvert     RuleType = "t"  // Toggle case
	RuleReverse    RuleType = "r"  // Reverse string
	RuleDuplicate  RuleType = "d"  // Duplicate word
	
	// Append/Prepend
	RuleAppend  RuleType = "$"  // Append character
	RulePrepend RuleType = "^"  // Prepend character
	
	// Deletion
	RuleDeleteFirst RuleType = "["  // Delete first character
	RuleDeleteLast  RuleType = "]"  // Delete last character
	RuleDeleteAt    RuleType = "D"  // Delete at position N
	
	// Replacement
	RuleReplace RuleType = "s"  // Replace character
	
	// Insertion
	RuleInsert RuleType = "i"  // Insert character at position
	
	// Leetspeak
	RuleLeetSpeak RuleType = "L"  // Apply leet speak
)

// Rule represents a single transformation rule
type Rule struct {
	Type   RuleType
	Params []string
}

// ParseRule parses a rule string into a Rule struct
func ParseRule(ruleStr string) (*Rule, error) {
	if len(ruleStr) == 0 {
		return &Rule{Type: RuleNone}, nil
	}
	
	rule := &Rule{
		Type:   RuleType(ruleStr[0:1]),
		Params: []string{},
	}
	
	// Extract parameters based on rule type
	if len(ruleStr) > 1 {
		switch rule.Type {
		case RuleAppend, RulePrepend:
			// Single character parameter
			rule.Params = []string{ruleStr[1:]}
		case RuleDeleteAt, RuleInsert:
			// Position parameter
			if len(ruleStr) > 1 {
				rule.Params = []string{ruleStr[1:2]}
				if len(ruleStr) > 2 {
					rule.Params = append(rule.Params, ruleStr[2:])
				}
			}
		case RuleReplace:
			// Two character parameters (old, new)
			if len(ruleStr) >= 3 {
				rule.Params = []string{ruleStr[1:2], ruleStr[2:3]}
			}
		}
	}
	
	return rule, nil
}

// ParseRuleString parses a multi-rule string (e.g., "c$1$2$3")
func ParseRuleString(ruleStr string) ([]*Rule, error) {
	if ruleStr == "" || ruleStr == ":" {
		return []*Rule{{Type: RuleNone}}, nil
	}
	
	var rules []*Rule
	i := 0
	
	for i < len(ruleStr) {
		ruleType := RuleType(ruleStr[i : i+1])
		params := []string{}
		i++
		
		// Extract parameters based on rule type
		switch ruleType {
		case RuleAppend, RulePrepend:
			if i < len(ruleStr) {
				params = append(params, string(ruleStr[i]))
				i++
			}
		case RuleDeleteAt, RuleInsert:
			if i < len(ruleStr) {
				params = append(params, string(ruleStr[i]))
				i++
				if ruleType == RuleInsert && i < len(ruleStr) {
					params = append(params, string(ruleStr[i]))
					i++
				}
			}
		case RuleReplace:
			if i+1 < len(ruleStr) {
				params = append(params, string(ruleStr[i]), string(ruleStr[i+1]))
				i += 2
			}
		}
		
		rules = append(rules, &Rule{
			Type:   ruleType,
			Params: params,
		})
	}
	
	return rules, nil
}

// CommonRules returns a list of commonly used rules
func CommonRules() []string {
	return []string{
		":",           // No change
		"l",           // All lowercase
		"u",           // All uppercase
		"c",           // Capitalize first
		"c $1",        // Capitalize + append 1
		"c $!",        // Capitalize + append !
		"c $1 $2",     // Capitalize + append 12
		"c $2 $0",     // Capitalize + append 20
		"c $2 $1",     // Capitalize + append 21
		"c $1 $2 $3",  // Capitalize + append 123
		"$1",          // Append 1
		"$!",          // Append !
		"$1 $2 $3",    // Append 123
		"$2 $0 $2 $0", // Append 2020
		"$2 $0 $2 $1", // Append 2021
		"$2 $0 $2 $2", // Append 2022
		"$2 $0 $2 $3", // Append 2023
		"$2 $0 $2 $4", // Append 2024
		"$2 $0 $2 $5", // Append 2025
		"^1",          // Prepend 1
		"^!",          // Prepend !
		"d",           // Duplicate
		"r",           // Reverse
		"c r",         // Capitalize and reverse
		"L",           // Leetspeak
		"c L",         // Capitalize and leetspeak
		"L $1",        // Leetspeak + append 1
		"c $@ $#",     // Capitalize + append @#
	}
}

// LeetSpeakMap returns common leet speak substitutions
func LeetSpeakMap() map[rune]rune {
	return map[rune]rune{
		'a': '4', 'A': '4',
		'e': '3', 'E': '3',
		'i': '1', 'I': '1',
		'o': '0', 'O': '0',
		's': '5', 'S': '5',
		't': '7', 'T': '7',
		'l': '1', 'L': '1',
		'g': '9', 'G': '9',
		'b': '8', 'B': '8',
	}
}

// ApplyLeetSpeak applies leet speak transformations
func ApplyLeetSpeak(word string) string {
	leetMap := LeetSpeakMap()
	result := strings.Builder{}
	
	for _, char := range word {
		if replacement, ok := leetMap[char]; ok {
			result.WriteRune(replacement)
		} else {
			result.WriteRune(char)
		}
	}
	
	return result.String()
}