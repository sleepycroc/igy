package exitcheck

import (
	"context"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Resolver supplies a consistent read-only view for a check. Candidates returns
// distinct live handles; an empty type or provider means no filter on that field.
type Resolver interface {
	Resolve(context.Context, token.Token) (Resolution, error)
	Candidates(context.Context, token.Type, string) ([]token.Token, error)
}

// Resolution distinguishes a live value (including an empty one) from a tombstone or miss.
// Return value variants, not pointers.
type Resolution interface{ resolution() }

// Value is plaintext and must never be included in notices.
type Value string

// Deleted identifies a tombstone.
type Deleted struct{}

// Unknown identifies a handle absent from the vault.
type Unknown struct{}

func (Value) resolution()   {}
func (Deleted) resolution() {}
func (Unknown) resolution() {}

// Checker binds the engine's policy and vault view.
type Checker struct {
	// Inspect may impose additional restrictions on the actual resolved
	// bytes after the wire type passes policy. It cannot override a denial.
	// Return a fresh block without plaintext, or nil to allow the value.
	Inspect  func(context.Context, Value) *Block
	Resolver Resolver
	Policy   Policy
}

// Preserve field context across the gaps between handles, without scanning
// the handles themselves or interpreting restored values as placeholders.
type inspection struct {
	resolved map[token.Token]Resolution
	fields   Fields
	Checker
}

// Reason identifies a refusal without exposing input text or vault diagnostics.
type Reason string

// Block reasons for the engine's notices.
const (
	Denied      Reason = "destination denied"
	Missing     Reason = "unknown token"
	Tombstone   Reason = "deleted token"
	NearMiss    Reason = "incorrect token spelling"
	Placeholder Reason = "credential placeholder"
	Unavailable Reason = "resolver unavailable"
)

// Block identifies an offense by half-open byte offsets. Token is set
// only for valid handles: malformed input may itself contain sensitive data.
// Candidates are suggestions only, never substitutions.
type Block struct {
	Reason     Reason
	Guidance   string
	Token      token.Token
	Candidates []token.Token
	Start, End int
}

// Result lists restored occurrences in input order for notices and timestamps.
type Result struct {
	Text     string
	Restored []token.Token
}

// Check returns the first refusal in source order, with no partial result.
func (c Checker) Check(ctx context.Context, dst Destination, text string) (Result, *Block) {
	result, blocks := c.CheckAll(ctx, dst, text)
	if len(blocks) != 0 {
		return Result{}, &blocks[0]
	}
	return result, nil
}

// CheckAll reports direct refusals in source order. If there are none,
// report the handles denied solely by the operation-wide credential rule.
// A propagated denial must not hide the filler that caused the refusal.
func (c Checker) CheckAll(ctx context.Context, dst Destination, text string) (Result, []Block) {
	// A token boundary does not start a new field.
	if m := standalone.FindStringSubmatchIndex(text); m != nil {
		b := c.suggest(ctx, token.KEY, "")
		b.Start, b.End = m[2], m[3]
		return Result{}, []Block{*b}
	}
	spans := token.Scan(text)
	resolved := c.lookup(ctx, spans)
	fields := ScanLiveFields(text, func(t token.Token) bool {
		_, live := resolved[t].(Value)
		return live
	})
	input := inspection{Checker: c, fields: fields, resolved: resolved}
	values := make([]Value, len(spans))
	var blocks, propagated []Block
	offset := 0
	for i, span := range spans {
		if span.Start < offset {
			// A split typo consumed this fragment of the same handle.
			offset = max(offset, span.End)
			continue
		}
		blocks = append(blocks, input.checkGap(ctx, text[offset:span.Start], offset)...)
		offset = span.End
		if span.Err != nil {
			b := c.typo(ctx, text[span.Start:span.End], text[span.End:])
			b.Start, b.End = span.Start, max(span.End, span.Start+b.End)
			blocks = append(blocks, *b)
			offset = b.End
			continue
		}
		value, b := input.inspect(ctx, span.Token, dst)
		indirect := b == nil && input.fields.index[span.Start].kind == ""
		if kind := input.fields.Kind(span.Start); b == nil && kind != "" {
			b = c.Policy.Check(dst, kind)
		}
		if b != nil {
			b.Start, b.End, b.Token = span.Start, span.End, span.Token
			if indirect {
				propagated = append(propagated, *b)
			} else {
				blocks = append(blocks, *b)
			}
			continue
		}
		values[i] = value
	}
	blocks = append(blocks, input.checkGap(ctx, text[offset:], offset)...)
	if len(blocks) != 0 {
		return Result{}, blocks
	}
	if len(propagated) != 0 {
		return Result{}, propagated
	}
	if len(spans) == 0 {
		return Result{Text: text}, nil
	}
	return substitute(text, spans, values)
}

// Substitute only after every occurrence has passed inspection. The
// original decoded bytes, not their JSON spelling, are checked above.
func substitute(text string, spans []token.Span, values []Value) (Result, []Block) {
	parts := make([]string, 0, 2*len(spans)+1)
	restored := make([]token.Token, len(spans))
	stringsInJSON := TextViews(text)
	offset := 0
	for i, span := range spans {
		value := string(values[i])
		if span.Token.Type() == token.PW {
			quoted, err := quotedAt(stringsInJSON, span.Start, value)
			if err != nil {
				return Result{}, []Block{*unavailable()}
			}
			value = quoted
		}
		parts = append(parts, text[offset:span.Start], value)
		restored[i] = span.Token
		offset = span.End
	}
	parts = append(parts, text[offset:])
	return Result{Text: strings.Join(parts, ""), Restored: restored}, nil
}

func unavailable() *Block {
	return &Block{Reason: Unavailable, Guidance: "Check vault access before retrying."}
}

// Resolve once per distinct handle. Policy and substitution must use the
// same result; a failed lookup cannot exempt an ID or permit a restore.
func (c Checker) lookup(ctx context.Context, spans []token.Span) map[token.Token]Resolution {
	if c.Resolver == nil {
		return nil
	}
	results := make(map[token.Token]Resolution, len(spans))
	for _, span := range spans {
		if _, seen := results[span.Token]; seen || span.Err != nil {
			continue
		}
		r, err := c.Resolver.Resolve(ctx, span.Token)
		if err != nil {
			r = nil
		}
		results[span.Token] = r
	}
	return results
}

func (c inspection) inspect(ctx context.Context, t token.Token, dst Destination) (Value, *Block) {
	switch v := c.resolved[t].(type) {
	case Value:
		if b := c.Policy.Check(dst, t.Type()); b != nil {
			return "", b
		}
		if c.Inspect != nil {
			if b := c.Inspect(ctx, v); b != nil {
				return "", b
			}
		}
		return v, nil
	case Deleted:
		return "", &Block{Reason: Tombstone, Guidance: "This token was deleted. Request a new token."}
	case Unknown:
		return "", &Block{Reason: Missing, Guidance: "Ask for a registered token and copy it verbatim."}
	case *Value, *Deleted, *Unknown:
		return "", unavailable()
	}
	return "", unavailable()
}
