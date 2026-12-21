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
	field    = `(?:[a-z0-9]+[_-])*(?:api[_-]?key|password|passwd|pw|token|secret|access[_-]?key)(?:[_-]\w+)?`
	position = `\b(?:bearer[ \t]+|` + field + `["']?[ \t]*[:=][ \t]*)["']?`
	template = `(?:\byour[_-]` + field + `\b|<` + field + `>|` +
		`\b(?:sk-|ghp_|sk_live_|sk_test_)[a-z0-9_.-]*x{3,}\b)`
	filler = `(?:x{3,}|changeme|placeholder|replace[_-]?me)\b`
)

var (
	credential = regexp.MustCompile(`(?i)` + position + `(` + filler + `|` + template + `)|` +
		`(` + template + `)|^\s*(x{3,})\s*$`)
	password     = regexp.MustCompile(`(?:^|[_<-])(?:password|passwd|pw)\b`)
	providerName = regexp.MustCompile(`(?i)(?:^|[_-])(openai|anthropic|github|stripe|google|aws|slack|gitlab|npm)[_-]`)
)

func (c Checker) placeholder(ctx context.Context, text string) *Block {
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
	if password.MatchString(hint) {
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
