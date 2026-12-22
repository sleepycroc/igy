package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// DeletedMarker is deliberately invalid as a token, so exitcheck blocks it.
const DeletedMarker = "⟦DELETED⟧"

// ErrSource indicates an unsupported masking source.
var ErrSource = errors.New("engine: invalid source")

type message struct {
	metadata metadataIndex
	ignored  map[string]bool
	saved    map[string]detect.Kind
	encoded  map[vault.Span]string
	// kinds is each live handle's type; owned maps the span of each other
	// accepted spelling (spelled) to the handle that owns it; touching
	// holds those touching a number in a JSON document.
	kinds    map[string]detect.Kind
	owned    map[vault.Span]string
	touching map[vault.Span]bool
	spelled  []detect.Finding
	numbers  []vault.Span
	detect   detector
	session  Session
	source   Source
	text     string
	opts     detect.Options
	// refuse makes a touching span an ErrSpellingInNumber, not a mask.
	refuse bool
}

// Mask replaces sensitive byte ranges and returns safe, separate notice lines.
func (e *Engine) Mask(ctx context.Context, session Session, source Source, text string) (Result, error) {
	return e.mask(ctx, session, source, text, nil, false)
}

// MaskOutside is Mask where no detector for new values ever sees the bytes
// of the numbers spans (the number tokens of a JSON document): saved values
// still match there. A request-bound text where another accepted spelling
// touches a number in a JSON document fails with ErrSpellingInNumber.
func (e *Engine) MaskOutside(ctx context.Context, session Session, source Source, text string,
	numbers []vault.Span,
) (Result, error) {
	return e.mask(ctx, session, source, text, numbers, true)
}

func (e *Engine) mask(ctx context.Context, session Session, source Source, text string,
	numbers []vault.Span, refuse bool,
) (Result, error) {
	switch source {
	case UserInput, ToolOutput, ModelBound:
	default:
		return Result{}, ErrSource
	}
	msg, err := e.catalog(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("list registrations: %w", err)
	}
	msg.session, msg.source, msg.text, msg.refuse = session, source, text, refuse
	msg.encoded, msg.numbers = make(map[vault.Span]string), numbers
	if msg, err = e.withSpellings(ctx, msg); err != nil {
		return Result{}, fmt.Errorf("scan saved spellings: %w", err)
	}
	spans, err := e.components(ctx, msg)
	if err != nil {
		return Result{}, fmt.Errorf("filter findings: %w", err)
	}
	parts := make([]string, 0, 2*len(spans)+1)
	var notices []string
	offset, added := 0, false
	for _, span := range spans {
		if span.visible() {
			continue
		}
		added = added || msg.covers(span.Start, span.End)
		replacement, notice, replaceErr := e.replace(ctx, msg, span)
		if replaceErr != nil {
			return Result{}, fmt.Errorf("mask span: %w", replaceErr)
		}
		parts = append(parts, text[offset:span.Start], replacement)
		offset = span.End
		if notice != "" {
			for range max(1, span.denials) {
				notices = append(notices, notice)
			}
		}
	}
	parts = append(parts, text[offset:])
	masked := strings.Join(parts, "")
	// Another accepted spelling may only change the contents of JSON
	// strings; the catalog's own masking stays as it was.
	if refuse && added && !keepsDocuments(text, masked) {
		return Result{}, ErrSpellingBreaksDocument
	}
	return Result{Text: masked, Notices: notices}, nil
}

// Detects reports whether MaskOutside would change any of texts, without
// registering a value, claiming a notice or writing to the vault; it fails
// where MaskOutside would.
func (e *Engine) Detects(ctx context.Context, texts []string) (bool, error) {
	msg, err := e.catalog(ctx)
	if err != nil {
		return false, fmt.Errorf("list registrations: %w", err)
	}
	msg.source, msg.refuse = ModelBound, true
	for _, text := range texts {
		msg.text, msg.encoded = text, make(map[vault.Span]string)
		scoped, scanErr := e.withSpellings(ctx, msg)
		if scanErr != nil {
			return false, fmt.Errorf("scan saved spellings: %w", scanErr)
		}
		spans, spanErr := e.components(ctx, scoped)
		if spanErr != nil {
			return false, fmt.Errorf("filter findings: %w", spanErr)
		}
		if slices.ContainsFunc(spans, func(m match) bool { return !m.visible() }) {
			return true, nil
		}
	}
	return false, nil
}

// The detector and token package share the closed uppercase wire vocabulary.
func normalize(kind detect.Kind, value string) string {
	norm, err := token.Normalize(token.Type(kind), value)
	if err != nil {
		return ""
	}
	return norm
}

func (e *Engine) catalog(ctx context.Context) (message, error) {
	list, err := e.v.List(ctx)
	if err != nil {
		return message{}, err
	}
	msg := message{
		metadata: indexMetadata(list), ignored: make(map[string]bool), saved: make(map[string]detect.Kind),
		kinds: make(map[string]detect.Kind), detect: e.detect,
	}
	msg.opts.Normalize = normalize
	for _, m := range list {
		if !m.DeletedAt.IsZero() {
			continue
		}
		r, resolveErr := e.v.Resolve(ctx, m.Token)
		if resolveErr != nil {
			return message{}, resolveErr
		}
		if r.Status != vault.Live {
			return message{}, vault.ErrDenied
		}
		effective, classErr := e.effectiveType(ctx, m, r.Value)
		if classErr != nil {
			return message{}, classErr
		}
		msg.saved[r.Value] = detect.Kind(effective)
		msg.kinds[m.Token] = detect.Kind(effective)
		ignored, ignoreErr := e.v.Ignored(ctx, effective, r.Value)
		if ignoreErr != nil {
			return message{}, ignoreErr
		}
		if ignored {
			msg.ignored[r.Value] = true
		}
		norm, normErr := token.Normalize(m.Type, r.Value)
		if normErr != nil {
			return message{}, normErr
		}
		kind := detect.Kind(m.Type)
		msg.opts.Registered = append(msg.opts.Registered, detect.Registered{Type: kind, Normalized: norm})
		if norm != r.Value {
			msg.opts.Registered = append(msg.opts.Registered, detect.Registered{Type: kind, Normalized: r.Value})
		}
		// Keep the wire type's normalization, but protect the actual stored
		// bytes as a credential during both masking and restore inspection.
		if effective != m.Type {
			msg.opts.Registered = append(msg.opts.Registered, detect.Registered{
				Type: detect.Kind(effective), Normalized: r.Value,
			})
		}
	}
	return msg, nil
}

func (e *Engine) effectiveType(ctx context.Context, m vault.Metadata, value string) (token.Type, error) {
	if m.Type == token.KEY {
		return m.Type, nil
	}
	kind, err := e.v.CredentialClass(ctx, m.Token, value)
	if err != nil {
		return "", fmt.Errorf("read credential class: %w", err)
	}
	return stricter(m.Type, kind), nil
}

func (e *Engine) replace(ctx context.Context, msg message, m match) (string, string, error) {
	if m.denials > 0 {
		return DeletedMarker, deletedNotice, nil
	}
	value := msg.value(m.Finding)
	kind := token.Type(m.Type)
	entry := vault.Entry{Type: kind, Value: value, Provider: m.Provider, Evidence: string(m.ProviderEvidence)}
	if m.Purpose != "" && m.Purpose != "unknown" {
		entry.Label = m.Provider + " " + m.Purpose
	}
	handle, owned := msg.owned[vault.Span{Start: m.Start, End: m.End}]
	var err error
	if !owned {
		handle, err = e.v.GetOrCreate(ctx, entry)
	}
	if errors.Is(err, vault.ErrDenied) {
		return DeletedMarker, deletedNotice, nil
	}
	if err != nil {
		return "", "", err
	}
	if msg.source == UserInput {
		if err = e.v.Touch(ctx, handle, vault.UserInput); err != nil {
			return "", "", err
		}
	}
	first, err := e.v.FirstNotice(ctx, vault.Notice{Session: string(msg.session), Token: handle, Kind: "masked"})
	if err != nil || !first {
		return handle, "", err
	}
	f := m.Finding
	if metadata, ok := msg.metadata[handle]; ok {
		metadata.Type = stricter(metadata.Type, kind)
		f = describeEntry(metadata, value)
		f.Status = m.Status
	} else {
		msg.metadata[handle] = vault.Metadata{Type: kind, Provider: entry.Provider, Label: entry.Label}
	}
	return handle, maskedNotice(f, msg.source, handle), nil
}
