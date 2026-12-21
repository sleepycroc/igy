package exitcheck

import (
	"context"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Generic fillers need a credential position (or an entire field of x's).
// Explicit credential templates and masked key prefixes supply their own
// context. Empty assignments, variable references and prose containing xxx
// are not credentials.
const (
	passwordPart = `(?:password|passwd|pw)`
	field        = `(?:[a-z0-9]+[_-])*(?:api[_-]?key|` + passwordPart + `|token|secret|access[_-]?key)(?:[_-]\w+)?`
	// Short options are command-specific. Do not let the field matcher
	// restart after a hyphen and reinterpret an unlisted flag as an assignment.
	flag = `--(?:password|passwd|api-?key|token|secret|client-secret|access-key)(?:[ \t]+|=)`
	// Quoted JSON keys may have a multiline value. A plain assignment
	// ends at the line break, even when there is no value.
	assignment = field + `(?:["']\s*:\s*|["']?[ \t]*[:=][ \t]*)`
	position   = `(?:^|[^\w-])(?:` + flag + `|bearer[ \t]+|` + assignment + `)["']?`
	template   = `(?:\byour[_-]` + field + `\b|<` + field + `>|` +
		`\b(?:sk-|ghp_|sk_live_|sk_test_)[a-z0-9_.-]*x{3,}\b)`
	filler = `(?:x{3,}|changeme|placeholder|replace[_-]?me)\b`
)

var (
	standalone   = regexp.MustCompile(`(?i)^\s*(x{3,})\s*$`)
	reference    = regexp.MustCompile(`\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\})`)
	valueStart   = regexp.MustCompile(`(?i)` + position)
	credential   = regexp.MustCompile(`(?i)` + position + `(` + filler + `|` + template + `)|(` + template + `)`)
	password     = regexp.MustCompile(`(?:^|[^a-z0-9])` + passwordPart + `(?:[_-]|\b)`)
	providerName = regexp.MustCompile(`(?:^|[^a-z0-9])(openai|anthropic|github|stripe|google|aws|slack|gitlab|npm)[_-]`)
)

// CredentialPositions maps the byte offset of each credential value to its
// field type. Use the same prefix grammar as placeholder checks, including
// the flag boundary that keeps unrelated options out of credential policy.
func CredentialPositions(text string) map[int]token.Type {
	positions := make(map[int]token.Type)
	for offset := 0; offset < len(text); {
		m := valueStart.FindStringIndex(text[offset:])
		if m == nil {
			break
		}
		start, end := offset+m[0], offset+m[1]
		// The last ASCII separator of a prefix can also be the leading
		// boundary of a nested prefix, as in "secret: Bearer …".
		offset = end - 1
		if end == len(text) || text[end] == '\r' || text[end] == '\n' {
			continue
		}
		kind := credentialKind(strings.ToLower(text[start:end]))
		positions[end] = kind
		// A detector may exclude padding inside opening quotes.
		trimmed := strings.TrimLeft(text[end:], " \t")
		positions[len(text)-len(trimmed)] = kind
	}
	return positions
}

func credentialKind(hint string) token.Type {
	if password.MatchString(hint) {
		return token.PW
	}
	return token.KEY
}

func (c Checker) placeholders(ctx context.Context, text string) []Block {
	// Hide variable names without shifting the byte offsets of later matches.
	if strings.Contains(text, "$") {
		text = reference.ReplaceAllStringFunc(text, func(ref string) string {
			return strings.Repeat("$", len(ref))
		})
	}
	matches := credential.FindAllStringSubmatchIndex(text, -1)
	blocks := make([]Block, 0, len(matches))
	for _, m := range matches {
		start, end := m[2], m[3]
		if start < 0 {
			start, end = m[4], m[5]
		}
		hint := strings.ToLower(text[m[0]:end])
		b := c.suggest(ctx, credentialKind(hint), provider(hint))
		b.Start, b.End = start, end
		blocks = append(blocks, *b)
	}
	return blocks
}

func (c Checker) suggest(ctx context.Context, kind token.Type, service string) *Block {
	if c.Resolver == nil {
		return unavailable()
	}
	candidates, err := c.Resolver.Candidates(ctx, kind, service)
	if err != nil {
		return unavailable()
	}
	b := &Block{Reason: Placeholder, Candidates: candidates, Guidance: "Request a registered credential token."}
	if len(candidates) > 0 {
		b.Guidance = "Replace the placeholder with the intended candidate token, copied verbatim."
	}
	return b
}

func provider(hint string) string {
	switch {
	case strings.Contains(hint, "sk-ant-"):
		return "anthropic"
	case strings.Contains(hint, "sk_test_"), strings.Contains(hint, "sk_live_"):
		return "stripe"
	case strings.Contains(hint, "ghp_"):
		return "github"
	case strings.Contains(hint, "sk-"):
		return "openai"
	}
	if m := providerName.FindStringSubmatch(hint); m != nil {
		return m[1]
	}
	return ""
}
