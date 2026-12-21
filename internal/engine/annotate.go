package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Annotate returns token-info lines for live handles and unconditional
// warnings for unusable handles. It never restores the input text.
func (e *Engine) Annotate(ctx context.Context, session Session, text string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spans := token.Scan(text)
	if len(spans) == 0 {
		return nil, nil
	}
	list, err := e.v.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list token metadata: %w", err)
	}
	metadata := indexMetadata(list)
	fields := exitcheck.ScanLiveFields(text, metadata.live)
	lines := make([]string, 0, len(spans))
	for _, s := range spans {
		if s.Err != nil {
			line := "[igy] blocked: incorrect token spelling. Copy the exact registered token."
			if text[s.Start:s.End] == DeletedMarker {
				line = deletedNotice
			}
			lines = append(lines, line)
			continue
		}
		handle := token.Format(s.Token)
		entry := metadata[handle]
		entry.Type = stricter(entry.Type, fields.Kind(s.Start))
		line, infoErr := e.info(ctx, session, entry)
		if infoErr != nil {
			return nil, fmt.Errorf("annotate token: %w", infoErr)
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func (e *Engine) info(ctx context.Context, session Session, m vault.Metadata) (string, error) {
	handle := m.Token
	if handle == "" {
		return "[igy] blocked: unknown token. Request a registered token.", nil
	}
	r, err := e.v.Resolve(ctx, handle)
	if err != nil {
		return "", err
	}
	switch r.Status {
	case vault.Unknown:
		return "", vault.ErrUnknown
	case vault.Deleted:
		return deletedNotice, nil
	case vault.Live:
	default:
		return "", vault.ErrSchema
	}
	m.Type, err = e.effectiveType(ctx, m, r.Value)
	if err != nil {
		return "", err
	}
	first, err := e.v.FirstNotice(ctx, vault.Notice{Session: string(session), Token: handle, Kind: "info"})
	if err != nil || !first {
		return "", err
	}
	f := describeEntry(m, r.Value)
	return "[igy] token info: " + handle + " = " + description(f) + keyStatus(f), nil
}

type metadataIndex map[string]vault.Metadata

func (entries metadataIndex) live(t token.Token) bool {
	entry, ok := entries[token.Format(t)]
	return ok && entry.DeletedAt.IsZero()
}

func indexMetadata(list []vault.Metadata) metadataIndex {
	byToken := make(metadataIndex, len(list))
	for _, m := range list {
		byToken[m.Token] = m
	}
	return byToken
}

// Only the detector's bounded vocabulary reaches notices. Feed the current
// label last so it can override the provider without changing the wire token.
func describeEntry(m vault.Metadata, value string) detect.Finding {
	if m.Type == token.KEY {
		opts := detect.Options{
			Label:      strings.Join(strings.Fields(m.Provider+" "+m.Label), " "),
			Registered: []detect.Registered{{Type: detect.Key, Normalized: normalize(detect.Key, value)}},
		}
		for _, key := range detect.Detect(value, opts) {
			if key.Registered {
				return key
			}
		}
	}
	return detect.Finding{Type: detect.Kind(m.Type)}
}
