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

func TestTwelveJSON(t *testing.T) {
	for name, value := range map[string]string{
		"html": "sample&value42", "quote": `sample"value42`, "backslash": `sample\value42`,
		"control": "prefix\n\tend", "separator": "one\u2028two\u2029three",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
			require.NoError(t, err)
			control, err := f.e.Mask(ctx, "", engine.ModelBound, value)
			require.NoError(t, err)
			require.Equal(t, h, control.Text)
			input, err := json.Marshal(map[string]string{"password": value})
			require.NoError(t, err)
			m, err := f.e.Mask(ctx, "", engine.ModelBound, string(input))
			require.NoError(t, err)
			var obj map[string]string
			require.NoError(t, json.Unmarshal([]byte(m.Text), &obj))
			require.Equal(t, h, obj["password"])
			require.Len(t, m.Notices, 1)
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
		})
	}
}

func TestTwelveEncoded(t *testing.T) {
	const composite = "fake\"\\/\n\t<&>é🚀"
	for _, tc := range []struct{ name, value, spelling string }{
		{"literal", "ZHVtbXlWYWx1ZQ==", "ZHVtbXlWYWx1ZQ=="},
		{"equals", "ZHVtbXlWYWx1ZQ==", `ZHVtbXlWYWx1ZQ\u003d\u003d`},
		{"percent", "ZHVtbXlWYWx1ZQ==", `ZHVtbXlWYWx1ZQ%3D%3D`},
		{"html", composite, `fake\"\\/\n\t\u003c\u0026\u003eé🚀`},
		{"plain", composite, `fake\"\\/\n\t<&>é🚀`},
		{"slash", composite, `fake\"\\\/\n\t<&>é🚀`},
		{"unicode", composite, `\u0066ake\u0022\u005C\u002f\u000a\u0009\u003C\u0026\u003E\u00E9\uD83D\uDE80`},
		{"partial", `fake"quoted-pass`, `\u0066ake\"quoted-pass`},
		{"leading", `"Alpha-fake`, `\"Alpha-fake`},
		{"trailing", `fake-tail"`, `fake-tail\"`},
		{"nonASCII", "가나다", `\uac00\ub098\ub2e4`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: tc.value})
			require.NoError(t, err)
			input := `{"value":"before ` + tc.spelling + ` after","value":"` + tc.spelling + `"}`
			m, err := f.e.Mask(ctx, "", engine.ModelBound, input)
			require.NoError(t, err)
			require.Equal(t, strings.ReplaceAll(input, tc.spelling, h), m.Text)
			require.True(t, json.Valid([]byte(m.Text)))
			require.Len(t, m.Notices, 2)
			truncated, err := f.e.Mask(ctx, "", engine.ModelBound, `log {"v":"`+tc.spelling)
			require.NoError(t, err)
			require.Equal(t, `log {"v":"`+h, truncated.Text)
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
			requireRestricted(t, f.e, h)
		})
	}
}

func TestTwelveNested(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "홍길동 & Jane"
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.NAME, Value: value})
	require.NoError(t, err)
	input := `{"name":"\uD64D길동 \u0026 Jane","other":"\uD64D"}`
	want := `{"name":"` + h + `","other":"\uD64D"}`
	for range 3 {
		outer, marshalErr := json.Marshal(input)
		require.NoError(t, marshalErr)
		input = string(outer)
		expected, marshalErr := json.Marshal(want)
		require.NoError(t, marshalErr)
		want = string(expected)
		masked, maskErr := f.e.Mask(ctx, "", engine.ModelBound, input)
		require.NoError(t, maskErr)
		require.Equal(t, want, masked.Text)
		require.True(t, json.Valid([]byte(masked.Text)))
		require.Len(t, masked.Notices, 1)
	}
}
