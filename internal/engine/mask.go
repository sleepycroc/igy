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
	metadata map[string]vault.Metadata
	ignored  map[string]bool
	session  Session
	source   Source
	text     string
}

// Mask replaces sensitive byte ranges and returns safe, separate notice lines.
func (e *Engine) Mask(ctx context.Context, session Session, source Source, text string) (Result, error) {
	switch source {
	case UserInput, ToolOutput, ModelBound:
	default:
		return Result{}, ErrSource
	}
	// Snapshot identities before scanning: a concurrent deletion must either
	// appear in the scan or invalidate a live registration below.
	list, err := e.v.List(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("list registrations: %w", err)
	}
	// Count every confirmed window; merge only when choosing replacement ranges.
	denied, err := e.v.ScanDeniedOccurrences(ctx, text)
	if err != nil {
		return Result{}, fmt.Errorf("scan denied values: %w", err)
	}
	msg := message{
		metadata: indexMetadata(list), ignored: make(map[string]bool),
		session: session, source: source, text: text,
	}
	opts, err := e.registrations(ctx, list, msg)
	if err != nil {
		return Result{}, fmt.Errorf("load registrations: %w", err)
	}
	candidates := selection{found: findings(text, opts), denied: make(map[vault.Span]bool, len(denied))}
	for _, hit := range denied {
		candidates.denied[hit] = true
	}
	spans, err := e.selectSpans(ctx, msg, candidates)
	if err != nil {
		return Result{}, fmt.Errorf("filter findings: %w", err)
	}
	parts := make([]string, 0, 2*len(spans)+1)
	var notices []string
	offset := 0
	for _, span := range spans {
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

// The detector and token package share the closed uppercase wire vocabulary.
func normalize(kind detect.Kind, value string) string {
	norm, err := token.Normalize(token.Type(kind), value)
	if err != nil {
		return ""
	}
	return norm
}

func (e *Engine) registrations(ctx context.Context, list []vault.Metadata, msg message) (detect.Options, error) {
	opts := detect.Options{Normalize: normalize}
	for _, m := range list {
		if !m.DeletedAt.IsZero() {
			continue
		}
		r, resolveErr := e.v.Resolve(ctx, m.Token)
		if resolveErr != nil {
			return detect.Options{}, resolveErr
		}
		if r.Status != vault.Live {
			// A deletion raced the scan. Do not pass an opaque value through.
			return detect.Options{}, vault.ErrDenied
		}
		ignored, ignoreErr := e.v.Ignored(ctx, m.Type, r.Value)
		if ignoreErr != nil {
			return detect.Options{}, ignoreErr
		}
		if ignored {
			// Do not register an ignored prefix, but remember the exact owner
			// in case another detector matches those same bytes under a new type.
			msg.ignored[r.Value] = true
			continue
		}
		norm, normErr := token.Normalize(m.Type, r.Value)
		if normErr != nil {
			return detect.Options{}, normErr
		}
		kind := detect.Kind(m.Type)
		opts.Registered = append(opts.Registered, detect.Registered{Type: kind, Normalized: norm})
		if norm != r.Value {
			opts.Registered = append(opts.Registered, detect.Registered{Type: kind, Normalized: r.Value})
		}
	}
	return opts, nil
}

// Ignore applies to an individual match, never the union of its neighbors.
// Normalized denials have the same priority as exact scan hits. Count a
// window only once, even when multiple detectors recognize it.
func (e *Engine) selectSpans(ctx context.Context, msg message, candidates selection) ([]match, error) {
	active := candidates.found[:0]
	for _, f := range candidates.found {
		window := vault.Span{Start: f.Start, End: f.End}
		if candidates.denied[window] {
			continue
		}
		value := msg.text[f.Start:f.End]
		kind := token.Type(f.Type)
		denied, err := e.v.Denied(ctx, kind, value)
		if err != nil {
			return nil, err
		}
		if denied {
			candidates.denied[window] = true
			continue
		}
		if msg.ignored[value] {
			continue
		}
		ignored, err := e.v.Ignored(ctx, kind, value)
		if err != nil {
			return nil, err
		}
		if !ignored {
			active = append(active, f)
		}
	}
	return merge(candidates.denied, separate(active), token.Scan(msg.text)), nil
}

func (e *Engine) replace(ctx context.Context, msg message, m match) (string, string, error) {
	if m.denials > 0 {
		return DeletedMarker, deletedNotice, nil
	}
	value := msg.text[m.Start:m.End]
	kind := token.Type(m.Type)
	entry := vault.Entry{Type: kind, Value: value, Provider: m.Provider, Evidence: string(m.ProviderEvidence)}
	if m.Purpose != "" && m.Purpose != "unknown" {
		entry.Label = m.Provider + " " + m.Purpose
	}
	handle, err := e.v.GetOrCreate(ctx, entry)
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
		f = describeEntry(metadata, value)
		f.Status = m.Status
	} else {
		msg.metadata[handle] = vault.Metadata{Type: kind, Provider: entry.Provider, Label: entry.Label}
	}
	return handle, maskedNotice(f, msg.source, handle), nil
}
