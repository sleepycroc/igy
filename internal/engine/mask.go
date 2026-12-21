package engine

import (
	"context"
	"errors"
	"fmt"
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
	handles  map[string]string
	numbers  map[string]savedNumber
	encoded  map[vault.Span]string
	session  Session
	source   Source
	text     string
	opts     detect.Options
	decoded  bool
	boundary StringBoundary
}

// Mask replaces sensitive byte ranges and returns safe, separate notice lines.
func (e *Engine) Mask(ctx context.Context, session Session, source Source, text string) (Result, error) {
	return e.mask(ctx, session, source, ModelText{Text: text})
}

// MaskDecoded reports replacements relative to the decoded text.
func (e *Engine) MaskDecoded(ctx context.Context, session Session, input ModelText) (Result, error) {
	return e.mask(ctx, session, Decoded, input)
}

func (e *Engine) mask(ctx context.Context, session Session, source Source, input ModelText) (Result, error) {
	text := input.Text
	savedOnly := source == SavedText
	decoded := source == Decoded || savedOnly
	switch source {
	case UserInput, ToolOutput, ModelBound:
	case Decoded, SavedText:
		source = ModelBound
	default:
		return Result{}, ErrSource
	}
	msg, err := e.catalog(ctx, source)
	if err != nil {
		return Result{}, fmt.Errorf("list registrations: %w", err)
	}
	msg.session, msg.text = session, text
	msg.decoded = decoded
	msg.boundary = input.StringBoundary
	msg.opts.SavedNumbersOnly = source == ModelBound && !decoded
	msg.opts.RegisteredOnly = savedOnly
	if err = e.claimedNumbers(ctx, &msg); err != nil {
		return Result{}, fmt.Errorf("read numeric aliases: %w", err)
	}
	msg.encoded = make(map[vault.Span]string)
	spans, err := e.components(ctx, msg)
	if err != nil {
		return Result{}, fmt.Errorf("filter findings: %w", err)
	}
	parts := make([]string, 0, 2*len(spans)+1)
	var notices []string
	var edits []Edit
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
		if decoded {
			edits = append(edits, Edit{Handle: replacement, Start: span.Start, End: span.End})
		}
		offset = span.End
		if notice != "" {
			for range max(1, span.denials) {
				notices = append(notices, notice)
			}
		}
	}
	parts = append(parts, text[offset:])
	return Result{Text: strings.Join(parts, ""), Notices: notices, Edits: edits}, nil
}

// The detector and token package share the closed uppercase wire vocabulary.
func normalize(kind detect.Kind, value string) string {
	norm, err := token.Normalize(token.Type(kind), value)
	if err != nil {
		return ""
	}
	return norm
}

func (e *Engine) catalog(ctx context.Context, source Source) (message, error) {
	list, err := e.v.List(ctx)
	if err != nil {
		return message{}, err
	}
	msg := message{
		source: source, metadata: indexMetadata(list), ignored: make(map[string]bool),
		saved: make(map[string]detect.Kind), numbers: make(map[string]savedNumber),
		handles: make(map[string]string),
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
		ignored, ignoreErr := e.v.Ignored(ctx, effective, r.Value)
		if ignoreErr != nil {
			return message{}, ignoreErr
		}
		if ignored {
			msg.ignored[r.Value] = true
		}
		forms, normErr := RegisteredValues(source, m.Type, r.Value)
		if normErr != nil {
			return message{}, normErr
		}
		msg.opts.Registered = append(msg.opts.Registered, forms...)
		if source == ModelBound {
			msg.indexForms(forms, savedNumber{original: r.Value, handle: m.Token})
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
	handle, err := msg.existingHandle(m, value)
	if err != nil {
		return "", "", err
	}
	if handle == "" {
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
	status := msg.keyStatus(f, handle)
	if metadata, ok := msg.metadata[handle]; ok {
		metadata.Type = stricter(metadata.Type, kind)
		f = describeEntry(metadata, value)
	} else {
		msg.metadata[handle] = vault.Metadata{Type: kind, Provider: entry.Provider, Label: entry.Label}
	}
	f.Status = status
	return handle, maskedNotice(f, msg.source, handle), nil
}
