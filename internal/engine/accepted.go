package engine

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// ErrUnsafeSpelling means a saved spelling cannot be masked as simple text.
var ErrUnsafeSpelling = errors.New("engine: unsafe saved spelling")

// A plan belongs to one request attempt. Only intact, literal string
// contents can supply edits. A later scan of a fragment or decoded document
// cannot authorize an edit that the original request did not authorize.
type spellingPlan struct {
	index *vault.SpellingIndex
	edits map[string][]vault.Spelling
}

// ForRequest checks the original wire bytes before the proxy splits the
// request into fields. Use CheckOutput on the serialized result before commit.
func (e *Engine) ForRequest(ctx context.Context, wire string) (*Engine, error) {
	scoped := *e
	scan, err := e.v.AddedSpellings(ctx)
	if err != nil {
		return nil, err
	}
	scoped.plan = &spellingPlan{index: scan}
	if scan == nil {
		return &scoped, nil
	}
	scoped.plan.edits = make(map[string][]vault.Spelling)
	if err = scoped.plan.inspect(wire); err != nil {
		return nil, err
	}
	return &scoped, nil
}

// CheckRequest checks the masked caller payload before adding any notices
// or protocol fields. Avoid a second serialization without added spellings.
func (e *Engine) CheckRequest(body any) error {
	if e.plan.index == nil {
		return nil
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return e.CheckOutput(string(data))
}

// CheckOutput rejects residual or newly exposed spellings in caller data.
func (e *Engine) CheckOutput(wire string) error {
	if e.plan.index == nil {
		return nil
	}
	hits, err := e.plan.callerHits(wire, true)
	if err != nil {
		return err
	}
	if len(hits) != 0 {
		return ErrUnsafeSpelling
	}
	return e.plan.decodedViews(wire, 0, true)
}

// A handle is a boundary, not text. Never put its bytes into the window
// matcher or join its neighbours. Keep offsets relative to the full view.
func (p *spellingPlan) callerHits(text string, output bool) ([]vault.Spelling, error) {
	if !strings.Contains(text, "⟦") {
		return p.index.Scan(text, output)
	}
	var found []vault.Spelling
	start := 0
	scan := func(end int) error {
		hits, err := p.index.Scan(text[start:end], output)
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

func (p *spellingPlan) inspect(text string) error {
	hits, err := p.callerHits(text, false)
	if err != nil {
		return err
	}
	if len(hits) == 0 {
		return p.decodedViews(text, 0, false)
	}
	if json.Valid([]byte(text)) {
		err = p.document(text, hits)
	} else {
		err = p.simple(text, hits)
	}
	if err != nil {
		return err
	}
	// A literal plus can be part of a standalone credential. In the
	// form interpretation only the hits without a plus survive.
	allowed := len(hits)
	for _, h := range hits {
		if strings.Contains(text[h.Start:h.End], "+") {
			allowed--
		}
	}
	return p.decodedViews(text, allowed, false)
}

// Decode the entire source, not just the successful parse of one record.
// JSON string escapes, URL triplets and form spaces are local rewrites:
// this also visits string contents in repeated members, lines and fragments.
// Every approved token is invariant under every rewrite (simple excludes
// all introducers). Thus any additional hit, even of the same spelling,
// must be refused. At the work limit, require evidence of a possible match.
func (p *spellingPlan) decodedViews(text string, allowed int, output bool) error {
	seen := map[string]bool{text: true}
	queue := []string{text}
	budget := 64*len(text) + 1<<16
	for len(queue) != 0 {
		view := queue[0]
		queue = queue[1:]
		if view != text {
			hits, err := p.callerHits(view, output)
			if err != nil {
				return err
			}
			if len(hits) != allowed {
				return ErrUnsafeSpelling
			}
		}
		for next := range exitcheck.DecodeLayers(view) {
			if !seen[next] {
				budget -= len(next)
				if budget < 0 {
					seen[next] = true
					return p.atLimit(seen)
				}
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return nil
}

func (p *spellingPlan) document(text string, hits []vault.Spelling) error {
	dec := newDocumentDecoder(text)
	var raw []vault.Spelling
	for len(hits) != 0 {
		at := int(dec.InputOffset())
		tok, err := dec.ReadToken()
		if err != nil {
			return ErrUnsafeSpelling
		}
		end := int(dec.InputOffset())
		if hits[0].Start >= end {
			continue
		}
		// A complete native number belongs to #49, not the string
		// matcher. CheckOutput still requires it to have been removed.
		if tok.Kind() == jsontext.KindNumber && hits[0].Start == end-len(tok.String()) && hits[0].End == end {
			hits = hits[1:]
			continue
		}
		if tok.Kind() != jsontext.KindString {
			return ErrUnsafeSpelling
		}
		content := tok.String()
		start := end - 1 - len(content)
		if strings.ContainsAny(text[at:end], `\+`) {
			return ErrUnsafeSpelling
		}
		var local []vault.Spelling
		for len(hits) != 0 && hits[0].Start < end {
			h := hits[0]
			hits = hits[1:]
			// Both neighbours must be content, not a delimiting quote.
			if h.Start <= start || h.End >= end-1 {
				return ErrUnsafeSpelling
			}
			raw = append(raw, h)
			h.Start, h.End = h.Start-start, h.End-start
			local = append(local, h)
		}
		if err = p.simple(content, local); err != nil {
			return err
		}
	}
	// Standalone Mask callers can supply a complete JSON body rather
	// than walking its strings as the proxy does.
	p.edits[text] = raw
	return nil
}

func (p *spellingPlan) simple(text string, hits []vault.Spelling) error {
	// Conservatively reject even unrelated escapes or record openers in
	// this token: an inline record can start before the immediate neighbour.
	if strings.ContainsAny(text, "\\\"%[]{}\r\n") || json.Valid([]byte(text)) {
		return ErrUnsafeSpelling
	}
	end := 0
	for _, hit := range hits {
		if hit.Start < end || ambiguous(text, hit.Start, hit.End) ||
			strings.ContainsAny(text[max(0, hit.Start-1):min(len(text), hit.End+1)], ":,") {
			return ErrUnsafeSpelling
		}
		end = hit.End
	}
	p.edits[text] = hits
	return nil
}

func (msg *message) own(hits []vault.Spelling) {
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
