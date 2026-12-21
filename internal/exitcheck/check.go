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
	Resolver Resolver
	Policy   Policy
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

// Check returns a zero Result on every refusal. Check the gaps separately so
// labels and restored plaintext are never interpreted as placeholders.
func (c Checker) Check(ctx context.Context, dst Destination, text string) (Result, *Block) {
	// A token boundary does not start a new field.
	if m := standalone.FindStringSubmatchIndex(text); m != nil {
		b := c.suggest(ctx, token.KEY, "")
		b.Start, b.End = m[2], m[3]
		return Result{}, b
	}
	spans := token.Scan(text)
	values := make([]Value, len(spans))
	offset := 0
	for i, span := range spans {
		if b := c.checkGap(ctx, text[offset:span.Start]); b != nil {
			b.Start += offset
			b.End += offset
			return Result{}, b
		}
		if span.Err != nil {
			b := c.typo(ctx, text[span.Start:span.End], text[span.End:])
			b.Start, b.End = span.Start, max(span.End, span.Start+b.End)
			return Result{}, b
		}
		value, b := c.resolve(ctx, dst, span.Token)
		if b != nil {
			b.Start, b.End, b.Token = span.Start, span.End, span.Token
			return Result{}, b
		}
		values[i] = value
		offset = span.End
	}
	if b := c.checkGap(ctx, text[offset:]); b != nil {
		b.Start += offset
		b.End += offset
		return Result{}, b
	}
	if len(spans) == 0 {
		return Result{Text: text}, nil
	}

	parts := make([]string, 0, 2*len(spans)+1)
	restored := make([]token.Token, len(spans))
	offset = 0
	for i, span := range spans {
		parts = append(parts, text[offset:span.Start], string(values[i]))
		restored[i] = span.Token
		offset = span.End
	}
	parts = append(parts, text[offset:])
	return Result{Text: strings.Join(parts, ""), Restored: restored}, nil
}

func unavailable() *Block {
	return &Block{Reason: Unavailable, Guidance: "Check vault access before retrying."}
}

func (c Checker) resolve(ctx context.Context, dst Destination, t token.Token) (Value, *Block) {
	if c.Resolver == nil {
		return "", unavailable()
	}
	resolution, err := c.Resolver.Resolve(ctx, t)
	if err != nil {
		return "", unavailable()
	}
	switch v := resolution.(type) {
	case Value:
		if guidance := c.Policy.denial(dst, t.Type()); guidance != "" {
			return "", &Block{Reason: Denied, Guidance: guidance}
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
