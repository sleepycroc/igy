package engine

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

var (
	// ErrUnsafeSpelling refuses caller text outside the literal-only policy.
	ErrUnsafeSpelling = errors.New("[igy] cannot safely mask a registered spelling")
	encodedText       = regexp.MustCompile(`%[[:xdigit:]]{2}|\\u[[:xdigit:]]{4}`)
	wireUnicode       = regexp.MustCompile(`\\u[[:xdigit:]]{4}`)
)

type spellingPlan struct {
	index *vault.SpellingIndex
	edits map[string][]vault.Spelling
}

// ForRequest examines caller strings before any masking or injection.
// The raw body is used only to recognize wire Unicode escapes. The parsed
// strings, not JSON punctuation or member order, determine literal hits.
func (e *Engine) ForRequest(ctx context.Context, body any, wire []byte) (*Engine, error) {
	index, err := e.v.AddedSpellings(ctx)
	if err != nil {
		return nil, err
	}
	scoped := *e
	scoped.plan = &spellingPlan{index: index}
	if index == nil {
		return &scoped, nil
	}
	scoped.plan.edits = make(map[string][]vault.Spelling)
	if wireUnicode.Match(wire) {
		return nil, ErrUnsafeSpelling
	}
	if err = scoped.plan.visit(body, wire != nil, false); err != nil {
		return nil, err
	}
	return &scoped, nil
}

// CheckRequest verifies that no literal addition survived in any caller
// field. Do not serialize: generated escapes and separators are not data.
func (e *Engine) CheckRequest(body any) error {
	if e.plan.index == nil {
		return nil
	}
	return e.plan.visit(body, false, true)
}

func (p *spellingPlan) visit(value any, quoted, output bool) error {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if err := p.inspect(key, quoted, output); err != nil {
				return err
			}
			if err := p.visit(child, quoted, output); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := p.visit(child, quoted, output); err != nil {
				return err
			}
		}
	case string:
		return p.inspect(v, quoted, output)
	}
	return nil
}

func nestedRecord(s string) bool {
	if json.Valid([]byte(s)) {
		return true
	}
	if strings.ContainsAny(s, "\r\n") {
		for line := range strings.SplitSeq(strings.ReplaceAll(s, "\r", "\n"), "\n") {
			if json.Valid([]byte(line)) {
				return true
			}
		}
	}
	return false
}

func (p *spellingPlan) inspect(text string, quoted, output bool) error {
	// A form can encode all its spaces as '+' with no percent triplet.
	// Treat it as ambiguous rather than constructing a decoded view.
	if !output && p.encoded(text) {
		return ErrUnsafeSpelling
	}
	hits, err := p.callerHits(text)
	if err != nil || len(hits) == 0 {
		return err
	}
	if output || strings.ContainsAny(text, "\\\"%[]{}\r\n") {
		return ErrUnsafeSpelling
	}
	end := 0
	for _, h := range hits {
		if h.Start < end || quoted && (h.Start == 0 || h.End == len(text)) ||
			ambiguous(text, h.Start, h.End) ||
			strings.ContainsAny(text[max(0, h.Start-1):min(len(text), h.End+1)], ":,") {
			return ErrUnsafeSpelling
		}
		end = h.End
	}
	p.edits[text] = hits
	return nil
}

func (p *spellingPlan) encoded(text string) bool {
	return p.index.FormSpace && strings.Contains(text, "+") || encodedText.MatchString(text) || nestedRecord(text)
}

// A handle splits regions; no match can consume its bytes or bridge it.
func (p *spellingPlan) callerHits(text string) ([]vault.Spelling, error) {
	if !strings.Contains(text, "⟦") {
		return p.index.Scan(text)
	}
	var found []vault.Spelling
	start := 0
	scan := func(end int) error {
		hits, err := p.index.Scan(text[start:end])
		if err != nil {
			return err
		}
		for _, hit := range hits {
			hit.Start, hit.End = hit.Start+start, hit.End+start
			found = append(found, hit)
		}
		return nil
	}
	for _, h := range token.Scan(text) {
		if h.Err != nil {
			continue
		}
		if err := scan(h.Start); err != nil {
			return nil, err
		}
		start = h.End
	}
	if err := scan(len(text)); err != nil {
		return nil, err
	}
	return found, nil
}

func (msg *message) own(hits []vault.Spelling) {
	if len(hits) == 0 {
		return
	}
	msg.owned = make(map[vault.Span]string, len(hits))
	for _, hit := range hits {
		msg.owned[hit.Span] = hit.Handle
		msg.spelled = append(msg.spelled, detect.Finding{
			Type: msg.kinds[hit.Handle], Start: hit.Start, End: hit.End, Registered: true,
		})
	}
}

func ambiguous(text string, start, end int) bool {
	before, size := utf8.DecodeLastRuneInString(text[:start])
	after, _ := utf8.DecodeRuneInString(text[end:])
	exponent := (before == 'e' || before == 'E') && start-size > 0 && isDigit(text[start-size-1])
	return isDigit(text[start]) && (exponent || strings.ContainsRune("0123456789-+.", before)) ||
		isDigit(text[end-1]) && strings.ContainsRune("0123456789.eE+-", after)
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
