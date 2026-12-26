package exitcheck

import (
	"context"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Generic fillers use operation-wide evidence. Explicit templates and
// masked provider prefixes also block on their own.
const (
	// LongOption matches the long password names used in options.
	LongOption = `pass(?:word|wd)?`
	// PasswordPart also includes the short names used in fields.
	PasswordPart = `(?:` + LongOption + `|pwd?)`
	field        = `(?:[a-z0-9]+[_-])*(?:api[_-]?key|password|passwd|pw|token|secret|access[_-]?key)(?:[_-]\w+)?`
	// Template and Filler are case-insensitive pattern fragments, not whole-value checks.
	Template = `(?:\byour[_-]` + field + `\b|<` + field + `>|` +
		`\b(?:sk-|ghp_|sk_live_|sk_test_)[a-z0-9_.-]*x{3,}\b)`
	// Filler only blocks when credential evidence is present.
	Filler = `(?:x{3,}|changeme|placeholder|replace[_-]?me)\b`
)

var (
	standalone   = regexp.MustCompile(`(?i)^\s*(x{3,})\s*$`)
	reference    = regexp.MustCompile(`\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\})`)
	credential   = regexp.MustCompile(`(?i)(` + Template + `)|` + Filler)
	password     = regexp.MustCompile(PasswordPart)
	providerName = regexp.MustCompile(`(?:^|[^a-z0-9])(openai|anthropic|github|stripe|google|aws|slack|gitlab|npm)[_-]`)
)

func credentialKind(hint string) token.Type {
	if password.MatchString(hint) {
		return token.PW
	}
	return token.KEY
}

func (c inspection) placeholders(ctx context.Context, text string, offset int) []Block {
	var blocks []Block
	for view := (sourceText{text: text}); ; {
		blocks = append(blocks, c.viewBlocks(ctx, view, offset)...)
		next, ok := view.unescape()
		if !ok {
			return blocks
		}
		view = next
	}
}

func (c inspection) viewBlocks(ctx context.Context, view sourceText, offset int) []Block {
	text := view.text
	// Hide variable names without shifting the byte offsets of later matches.
	if strings.Contains(text, "$") {
		text = reference.ReplaceAllStringFunc(text, func(ref string) string {
			return strings.Repeat("$", len(ref))
		})
	}
	matches := credential.FindAllStringSubmatchIndex(text, -1)
	blocks := make([]Block, 0, len(matches))
	for _, m := range matches {
		start, end := view.raw(m[0]), view.raw(m[1])
		hint := c.fields.at(offset + start)
		contextual := hint.kind != ""
		if !contextual && m[2] < 0 {
			continue
		}
		if m[2] >= 0 {
			explicit := hintFor(text[m[0]:m[1]])
			hint.kind = explicit.kind
			if explicit.service != "" {
				hint.service = explicit.service
			}
		}
		b := c.suggest(ctx, hint.kind, hint.service)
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
