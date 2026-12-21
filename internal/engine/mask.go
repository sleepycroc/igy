package engine

import (
	"cmp"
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
	metadata map[string]vault.Metadata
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
	opts, err := e.registrations(ctx, list)
	if err != nil {
		return Result{}, fmt.Errorf("load registrations: %w", err)
	}
	spans := merge(denied, findings(text, opts), token.Scan(text))
	msg := message{indexMetadata(list), session, source, text}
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

func (e *Engine) registrations(ctx context.Context, list []vault.Metadata) (detect.Options, error) {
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

type match struct {
	detect.Finding
	denials int
}

// Registrations win ties, but a short registration can displace an entire
// credential in Detect. Recover the unranked coverage only on such hits.
func findings(text string, opts detect.Options) []detect.Finding {
	found := detect.Detect(text, opts)
	if !slices.ContainsFunc(found, func(f detect.Finding) bool { return f.Registered }) {
		return found
	}
	found = append(found, detect.Detect(text, detect.Options{})...)
	slices.SortStableFunc(found, func(a, b detect.Finding) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(b.End, a.End))
	})
	return found
}

// Redact the union of overlapping ranges. Never store a larger value
// containing a denial, or restore a crossing match as personal data.
func merge(denied []vault.Span, findings []detect.Finding, handles []token.Span) []match {
	all := make([]match, 0, len(denied)+len(findings))
	for _, d := range denied {
		all = append(all, match{Finding: detect.Finding{Start: d.Start, End: d.End}, denials: 1})
	}
	for _, f := range findings {
		// A registered word may also occur in an existing token label.
		for len(handles) > 0 && handles[0].End <= f.Start {
			handles = handles[1:]
		}
		if len(handles) > 0 && handles[0].Start <= f.Start && f.End <= handles[0].End && handles[0].Err == nil {
			continue
		}
		all = append(all, match{Finding: f})
	}
	slices.SortStableFunc(all, func(a, b match) int { return cmp.Compare(a.Start, b.Start) })
	merged := all[:0]
	for _, m := range all {
		last := len(merged) - 1
		if last >= 0 && merged[last].End > m.Start {
			if m.End > merged[last].End {
				merged[last].Finding = detect.Finding{Type: detect.Password, Start: merged[last].Start, End: m.End}
			}
			merged[last].denials += m.denials
		} else {
			merged = append(merged, m)
		}
	}
	return merged
}

func (e *Engine) replace(ctx context.Context, msg message, m match) (string, string, error) {
	if m.denials > 0 {
		return DeletedMarker, deletedNotice, nil
	}
	value := msg.text[m.Start:m.End]
	kind := token.Type(m.Type)
	denied, err := e.v.Denied(ctx, kind, value)
	if err != nil {
		return "", "", err
	}
	if denied {
		return DeletedMarker, deletedNotice, nil
	}
	ignored, err := e.v.Ignored(ctx, kind, value)
	if err != nil {
		return "", "", err
	}
	if ignored {
		return value, "", nil
	}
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
