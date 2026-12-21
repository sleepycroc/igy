package proxy

import (
	"context"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// The same request-local index gates native and embedded numeric slots.
type matcher struct {
	exact       func(string) string
	forms       map[string]bool
	pathStarts  map[byte][]string
	backslashes []detect.Registered
}

func (m *matcher) literalSlashes(text string) map[int]bool {
	if len(m.backslashes) == 0 || !strings.Contains(text, `\`) {
		return nil
	}
	literal := make(map[int]bool)
	opts := detect.Options{RegisteredOnly: true, Registered: m.backslashes}
	for _, hit := range detect.Detect(text, opts) {
		for i := hit.Start; i < hit.End; i++ {
			if text[i] == '\\' {
				literal[i] = true
			}
		}
	}
	return literal
}

// In unquoted logs a path separator can look like a control escape at
// the start of a pasted secret. Prefer the literal letter only when the
// complete saved spelling matches the decoded suffix. The source map
// still covers both bytes, so the separator cannot escape the handle.
func (m *matcher) pathText(decoded string, raw func(int) int) string {
	var adjusted []byte
	for i := range len(decoded) {
		if decoded[i] >= ' ' || raw(i+1)-raw(i) != 2 {
			continue
		}
		for _, value := range m.pathStarts[decoded[i]] {
			if strings.HasPrefix(decoded[i+1:], value[1:]) {
				if adjusted == nil {
					adjusted = []byte(decoded)
				}
				adjusted[i] = value[0]
				break
			}
		}
	}
	if adjusted != nil {
		return string(adjusted)
	}
	return decoded
}

func (m *matcher) matches(literal string) bool {
	return m.forms[literal] || m.exact(literal) != ""
}

func (x *exchange) savedMatcher(ctx context.Context) (*matcher, error) {
	exact, err := x.vault.ExactAliases(ctx)
	if err != nil {
		return nil, err
	}
	list, err := x.vault.List(ctx)
	if err != nil {
		return nil, err
	}
	m := &matcher{exact: exact, forms: make(map[string]bool), pathStarts: make(map[byte][]string)}
	for _, entry := range list {
		if !entry.DeletedAt.IsZero() {
			continue
		}
		r, resolveErr := x.vault.Resolve(ctx, entry.Token)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if r.Status != vault.Live {
			return nil, vault.ErrDenied
		}
		forms, normErr := engine.RegisteredValues(engine.ModelBound, entry.Type, r.Value)
		if normErr != nil {
			return nil, normErr
		}
		for _, form := range forms {
			m.index(form)
		}
	}
	return m, nil
}

func (m *matcher) index(form detect.Registered) {
	s := form.Normalized
	if s == "" {
		return
	}
	if detect.JSONNumber(s) {
		m.forms[s] = true
	}
	if strings.Contains(s, `\`) {
		m.backslashes = append(m.backslashes, form)
	}
	control, _ := exitcheck.DecodeJSONLayer(`\`+s[:1], nil)
	if len(control) == 1 && control[0] < ' ' {
		m.pathStarts[control[0]] = append(m.pathStarts[control[0]], s)
	}
}
