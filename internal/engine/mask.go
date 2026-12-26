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
	numbers  []vault.Span
	detect   detector
	session  Session
	source   Source
	text     string
	opts     detect.Options
}

// Mask replaces sensitive byte ranges and returns safe, separate notice lines.
func (e *Engine) Mask(ctx context.Context, session Session, source Source, text string) (Result, error) {
	results, err := e.MaskBatch(ctx, session, source, []string{text})
	if err != nil {
		return Result{}, err
	}
	return results[0], nil
}

// MaskBatch resolves every operand before rendering any of them. Each
// operand keeps its own boundaries, credential context and notice order.
func (e *Engine) MaskBatch(ctx context.Context, session Session, source Source, texts []string) ([]Result, error) {
	if source != UserInput && source != ToolOutput && source != ModelBound {
		return nil, ErrSource
	}
	err := e.prepare(ctx, func(scan *Engine) error {
		// Reserve original matches across operands before any context can
		// claim their spelling. Both passes share one staged commit.
		if len(texts) > 1 {
			original := *scan
			original.contextual = nil
			if err := original.discoverBatch(ctx, texts); err != nil {
				return err
			}
		}
		return scan.discoverBatch(ctx, texts)
	})
	if err != nil {
		return nil, err
	}
	results := make([]Result, len(texts))
	for i, text := range texts {
		results[i], err = e.MaskOutside(ctx, session, source, text, nil)
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

func (e *Engine) discoverBatch(ctx context.Context, texts []string) error {
	for _, text := range texts {
		if _, err := e.MaskOutside(ctx, "", ModelBound, text, nil); err != nil {
			return err
		}
	}
	return nil
}

// Prepare commits discoveries before the normal saved-value matcher runs.
// A file can stream its first pass without retaining the entire transcript.
// No user timestamps or session notices are claimed during discovery.
func (e *Engine) Prepare(ctx context.Context, visit func(discover func(string) error) error) error {
	return e.prepare(ctx, func(scan *Engine) error {
		return visit(func(text string) error {
			_, err := scan.MaskOutside(ctx, "", ModelBound, text, nil)
			return err
		})
	})
}

func (e *Engine) prepare(ctx context.Context, discover func(*Engine) error) error {
	for range 3 {
		v := e.v.Staged()
		err := discover(e.With(v))
		if err != nil {
			return err
		}
		if err = v.Commit(ctx); !errors.Is(err, vault.ErrConflict) {
			return err
		}
	}
	return vault.ErrConflict
}

// MaskOutside masks one field of a unit. No detector for new values ever sees the bytes
// of the numbers spans (the number tokens of a JSON document): saved values
// still match there.
func (e *Engine) MaskOutside(ctx context.Context, session Session, source Source, text string,
	numbers []vault.Span,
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
	msg.session, msg.source, msg.text = session, source, text
	msg.encoded, msg.numbers = make(map[vault.Span]string), numbers
	spans, err := e.components(ctx, msg)
	if err != nil {
		return Result{}, fmt.Errorf("filter findings: %w", err)
	}
	parts := make([]string, 0, 2*len(spans)+1)
	var notices []string
	offset := 0
	for _, span := range spans {
		if span.visible() {
			continue
		}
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
	return Result{Text: strings.Join(parts, ""), Notices: notices}, nil
}

// Detects reports whether Mask would change any of texts, without
// registering a value, claiming a notice or writing to the vault.
func (e *Engine) Detects(ctx context.Context, texts []string) (bool, error) {
	msg, err := e.catalog(ctx)
	if err != nil {
		return false, fmt.Errorf("list registrations: %w", err)
	}
	msg.source = ModelBound
	for _, text := range texts {
		msg.text, msg.encoded = text, make(map[vault.Span]string)
		spans, spanErr := e.components(ctx, msg)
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

func (e *Engine) loadCatalog(ctx context.Context) (message, error) {
	list, err := e.v.List(ctx)
	if err != nil {
		return message{}, err
	}
	msg := message{
		metadata: indexMetadata(list), ignored: make(map[string]bool), saved: make(map[string]detect.Kind),
		detect: e.detect,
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
		msg.saved[r.Value] = detect.Kind(effective)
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
	handle, err := e.v.MaskOwner(ctx, entry)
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
