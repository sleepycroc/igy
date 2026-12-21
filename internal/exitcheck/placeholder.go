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
	flag         = `(?:^|\s)(?:--` + field + `|(?-i:-p))[ \t]+`
	position     = `(?:` + flag + `|\bbearer[ \t]+|\b` + field + `["']?\s*[:=]\s*)["']?`
	template     = `(?:\byour[_-]` + field + `\b|<` + field + `>|` +
		`\b(?:sk-|ghp_|sk_live_|sk_test_)[a-z0-9_.-]*x{3,}\b)`
	filler = `(?:x{3,}|changeme|placeholder|replace[_-]?me)\b`
)

var (
	standalone   = regexp.MustCompile(`(?i)^\s*(x{3,})\s*$`)
	reference    = regexp.MustCompile(`\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\})`)
	credential   = regexp.MustCompile(`(?i)` + position + `(` + filler + `|` + template + `)|(` + template + `)`)
	password     = regexp.MustCompile(`(?:^|[_<-])` + passwordPart + `(?:[_-]|\b)`)
	providerName = regexp.MustCompile(`(?i)(?:^|[_-])(openai|anthropic|github|stripe|google|aws|slack|gitlab|npm)[_-]`)
)

func (c Checker) placeholder(ctx context.Context, text string) *Block {
	// Hide variable names without shifting the byte offsets of later matches.
	if strings.Contains(text, "$") {
		text = reference.ReplaceAllStringFunc(text, func(ref string) string {
			return strings.Repeat("$", len(ref))
		})
	}
	m := credential.FindStringSubmatchIndex(text)
	if m == nil {
		return nil
	}
	start, end := m[0], m[1]
	for i := 2; i < len(m); i += 2 {
		if m[i] >= 0 {
			start, end = m[i], m[i+1]
			break
		}
	}
	hint := strings.ToLower(text[m[0]:end])
	kind := token.KEY
	if strings.HasPrefix(strings.TrimSpace(hint), "-p") || password.MatchString(hint) {
		kind = token.PW
	}
	b := c.suggest(ctx, kind, provider(hint))
	b.Start, b.End = start, end
	return b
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
	if m := providerName.FindStringSubmatch(strings.TrimLeft(hint, "<")); m != nil {
		return m[1]
	}
	return ""
}
