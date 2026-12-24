package repoconfig

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxPathInstructions     = 32
	maxPathInstructionBytes = 1024
)

// PathInstruction attaches a review instruction to files matching Pattern.
type PathInstruction struct {
	Pattern string
	Text    string
}

// parsePathInstruction splits a "<glob>: <instruction>" list item.
func parsePathInstruction(item string) (PathInstruction, bool) {
	pattern, text, ok := strings.Cut(item, ": ")
	if !ok {
		return PathInstruction{}, false
	}
	pattern = strings.TrimSpace(strings.Trim(pattern, `"'`))
	text = strings.TrimSpace(text)
	if pattern == "" || text == "" {
		return PathInstruction{}, false
	}
	if len(text) > maxPathInstructionBytes {
		end := maxPathInstructionBytes
		for end > 0 && !utf8.RuneStart(text[end]) {
			end--
		}
		text = text[:end]
	}
	return PathInstruction{Pattern: pattern, Text: text}, true
}

// InstructionsForPaths renders the path instructions whose glob matches at least one
// changed path. It returns "" when nothing matches.
func (c Config) InstructionsForPaths(changedPaths []string) string {
	if len(c.PathInstructions) == 0 || len(changedPaths) == 0 {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, pi := range c.PathInstructions {
		if n >= maxPathInstructions {
			break
		}
		var shown [3]string
		matched := 0
		for _, p := range changedPaths {
			if matchesAny(p, []string{pi.Pattern}) {
				if matched < len(shown) {
					shown[matched] = p
				}
				matched++
			}
		}
		if matched == 0 {
			continue
		}
		if n == 0 {
			b.WriteString("### Path-specific review instructions\n")
		}
		n++
		more := ""
		if matched > len(shown) {
			more = fmt.Sprintf(" and %d more", matched-len(shown))
		}
		fmt.Fprintf(&b, "- For files matching `%s` (%s%s): %s\n", pi.Pattern, strings.Join(shown[:min(matched, len(shown))], ", "), more, pi.Text)
	}
	return strings.TrimSpace(b.String())
}
