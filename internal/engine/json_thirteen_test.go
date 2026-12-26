package engine_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestThirteenJSON(t *testing.T) {
	for _, tc := range []struct{ name, value, spelling, want string }{
		{"percent", "sample%20value42", `\u0073ample%20value42`, "~"},
		{"percentUtf", "café%20&abc", `caf\u00e9%20&abc`, "~"},
		{"percentCtrl", "sample%20value42", `\u0073ample%2520value42`, "~"},
		{"normal", "sample&value42", `sample\u0026value42`, "~"},
		{"partial", "sample&value42", `sample\u0026value4`, `sample\u0026value4`},
		{"near", "northern&sun", `\northern\u0026sun`, `\northern\u0026sun`},
		{"nearFull", "northern&sun", `\nnorthern\u0026sun`, `\n~`},
		{"nearEnd", `sample&tail\`, `sample\u0026tail\"end`, `sample\u0026tail\"end`},
		{"emailBefore", "agent@example.invalid", `\u003aag\u0065nt@example.invalid`, `\u003a~`},
		{"multiple", "sample%20value42", `\u0073ample%20value42`, "~"},
		{"both", "northern&sun", `\northern\u0026sun northern\u0026sun`, `\northern\u0026sun ~`},
		{"nestedNear", "northern&sun", `\northern\u0026sun northern\u0026sun`, `\northern\u0026sun ~`},
		{"escapeTail", "sample&tail", `sample\u0026tail\u000a`, `~\u000a`},
		{"insideHex", "0026fake&end", `\u0026fake\u0026end`, `\u0026fake\u0026end`},
		{"literalTail", `sample\`, `sample\"end`, `~end`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: tc.value})
			require.NoError(t, err)
			// A password field cannot widen an existing registered spelling.
			const before, after = `{"password_hint":"`, `","tag":"ok"}`
			wire := before + tc.spelling + after
			want := before + strings.ReplaceAll(tc.want, "~", h) + after
			if tc.name == "multiple" || tc.name == "nestedNear" {
				wire = marshalLayer(t, wire)
				want = marshalLayer(t, want)
			}
			m, err := f.e.Mask(ctx, "", engine.ModelBound, wire)
			require.NoError(t, err)
			require.True(t, json.Valid([]byte(m.Text)), "invalid JSON: %q", m.Text)
			require.Equal(t, want, m.Text)

			field := strings.Replace(wire, "password_hint", "password", 1)
			full, err := f.e.Mask(ctx, "", engine.ModelBound, field)
			require.NoError(t, err)
			if !strings.Contains(tc.want, "~") {
				// A near miss has no registered span to protect. Learn the
				// decoded value once, not the JSON source spelling.
				var decoded string
				require.NoError(t, json.Unmarshal([]byte(`"`+tc.spelling+`"`), &decoded))
				learned, lookupErr := f.v.Lookup(ctx, token.PW, decoded)
				require.NoError(t, lookupErr)
				require.Equal(t, `{"password":"`+learned+after, full.Text)
				entries, listErr := f.v.List(ctx)
				require.NoError(t, listErr)
				require.Len(t, entries, 2)
				replayed, replayErr := f.e.Mask(ctx, "", engine.ModelBound, decoded)
				require.NoError(t, replayErr)
				require.Equal(t, learned, replayed.Text)
				return
			}
			require.Equal(t, strings.Replace(want, "password_hint", "password", 1), full.Text)
		})
	}
}

func TestThirteenMarshal(t *testing.T) {
	for name, value := range map[string]string{
		"html": "sample%20&value42", "quote": `sample%21"value42`,
		"newline": "sample%20\nvalue42", "backslash": `sample%20\value42`,
		"control": "sample&value42",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
			require.NoError(t, err)
			raw, err := f.e.Mask(ctx, "", engine.ModelBound, value)
			require.NoError(t, err)
			require.Equal(t, h, raw.Text)
			wire := `{"password":` + marshalLayer(t, value) + `}`
			want := `{"password":"` + h + `"}`
			for _, depth := range []string{"object", "nested", "double"} {
				t.Run(depth, func(t *testing.T) {
					m, maskErr := f.e.Mask(ctx, "", engine.ModelBound, wire)
					require.NoError(t, maskErr)
					require.Equal(t, want, m.Text)
					require.Len(t, m.Notices, 1)
				})
				wire = marshalLayer(t, wire)
				want = marshalLayer(t, want)
			}
		})
	}
}

func marshalLayer(t *testing.T, value string) string {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return string(data)
}
