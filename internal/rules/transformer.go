package rules

import (
	"strconv"
	"strings"
	"unicode"
)

// Transformer applies transformation rules to words
type Transformer struct{}

// NewTransformer creates a new transformer
func NewTransformer() *Transformer {
	return &Transformer{}
}

// Transform applies a single rule to a word
func (t *Transformer) Transform(word string, rule *Rule) string {
	switch rule.Type {
	case RuleNone:
		return word
		
	case RuleLowercase:
		return strings.ToLower(word)
		
	case RuleUppercase:
		return strings.ToUpper(word)
		
	case RuleCapitalize:
		if len(word) == 0 {
			return word
		}
		return strings.ToUpper(string(word[0])) + strings.ToLower(word[1:])
		
	case RuleInvert:
		return t.toggleCase(word)
		
	case RuleReverse:
		return t.reverse(word)
		
	case RuleDuplicate:
		return word + word
		
	case RuleAppend:
		if len(rule.Params) > 0 {
			return word + rule.Params[0]
		}
		return word
		
	case RulePrepend:
		if len(rule.Params) > 0 {
			return rule.Params[0] + word
		}
		return word
		
	case RuleDeleteFirst:
		if len(word) > 0 {
			return word[1:]
		}
		return word
		
	case RuleDeleteLast:
		if len(word) > 0 {
			return word[:len(word)-1]
		}
		return word
		
	case RuleDeleteAt:
		if len(rule.Params) > 0 {
			pos, err := strconv.Atoi(rule.Params[0])
			if err == nil && pos >= 0 && pos < len(word) {
				return word[:pos] + word[pos+1:]
			}
		}
		return word
		
	case RuleReplace:
		if len(rule.Params) >= 2 {
			return strings.ReplaceAll(word, rule.Params[0], rule.Params[1])
		}
		return word
		
	case RuleInsert:
		if len(rule.Params) >= 2 {
			pos, err := strconv.Atoi(rule.Params[0])
			if err == nil && pos >= 0 && pos <= len(word) {
				return word[:pos] + rule.Params[1] + word[pos:]
			}
		}
		return word
		
	case RuleLeetSpeak:
		return ApplyLeetSpeak(word)
		
	default:
		return word
	}
}

// TransformMultiple applies multiple rules to a word
func (t *Transformer) TransformMultiple(word string, rules []*Rule) string {
	result := word
	for _, rule := range rules {
		result = t.Transform(result, rule)
	}
	return result
}

// toggleCase toggles the case of each character
func (t *Transformer) toggleCase(word string) string {
	result := strings.Builder{}
	for _, char := range word {
		if unicode.IsUpper(char) {
			result.WriteRune(unicode.ToLower(char))
		} else if unicode.IsLower(char) {
			result.WriteRune(unicode.ToUpper(char))
		} else {
			result.WriteRune(char)
		}
	}
	return result.String()
}

// reverse reverses a string
func (t *Transformer) reverse(word string) string {
	runes := []rune(word)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

// GenerateVariations generates common variations of a word
func (t *Transformer) GenerateVariations(word string) []string {
	variations := []string{word}
	
	// Add common transformations
	variations = append(variations, strings.ToLower(word))
	variations = append(variations, strings.ToUpper(word))
	variations = append(variations, t.Transform(word, &Rule{Type: RuleCapitalize}))
	
	// Add numbers
	for i := 0; i <= 9; i++ {
		variations = append(variations, word+strconv.Itoa(i))
		variations = append(variations, t.Transform(word, &Rule{Type: RuleCapitalize})+strconv.Itoa(i))
	}
	
	// Add common suffixes
	commonSuffixes := []string{"!", "!!", "123", "1234", "@", "#", "$", "2024", "2025"}
	for _, suffix := range commonSuffixes {
		variations = append(variations, word+suffix)
		variations = append(variations, t.Transform(word, &Rule{Type: RuleCapitalize})+suffix)
	}
	
	// Add leet speak
	variations = append(variations, ApplyLeetSpeak(word))
	variations = append(variations, ApplyLeetSpeak(t.Transform(word, &Rule{Type: RuleCapitalize})))
	
	return variations
}