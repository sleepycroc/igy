package proxy_test

import (
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// R11-2/3: an automatic lookup does not turn syntax into a spelling.
func TestAutomaticSpellingIgnoresWireSyntax(t *testing.T) {
	for _, aliases := range [][]string{
		{`"true,"`, "true,"},
		{`"42,"`, "42,"},
		{`"u003c"`, "u003c"},
		{`ALPHA@EXAMPLE.INVALID","Z`, `alpha@example.invalid","z`},
	} {
		t.Run(aliases[1], func(t *testing.T) {
			f := setup(t)
			kind := token.KEY
			if strings.Contains(aliases[1], "@") {
				kind = token.EMAIL
			}
			first, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: aliases[0]})
			require.NoError(t, err)
			second, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: aliases[1]})
			require.NoError(t, err)
			require.Equal(t, first, second)
			const a, b, c = `"a":"alpha@example.invalid"`, `"z":true`, `"n":42`
			var previous string
			for _, order := range [][]string{{a, b, c}, {a, c, b}, {b, a, c}, {b, c, a}, {c, a, b}, {c, b, a}} {
				body := `{"input":"a < b","metadata":{` + strings.Join(order, ",") + `}}`
				sent, _ := f.post(exchange{path: resp, body: body, reply: `{}`})
				require.Contains(t, sent, `"input":"a \u003c b\n[igy] masked:`)
				if previous != "" {
					require.Equal(t, previous, sent)
				}
				previous = sent
			}
		})
	}
}

// R11-1: the prefix and suffix of a generated handle must not complete
// an alias. Retain both known failing seeds in the default sample.
func TestSpellingCannotCrossHandle(t *testing.T) {
	cfg := wireConfig(t)
	for i := range corpusSize(128, 2) {
		seed := byte(i)
		if !fullCorpus {
			seed = []byte{89, 115}[i]
		}
		t.Run(strconv.Itoa(int(seed)), func(t *testing.T) {
			cfg.Paths.VaultDB = filepath.Join(t.TempDir(), "vault.db")
			v, err := (vault.Options{Random: rand.NewChaCha8([32]byte{seed})}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, v.Close()) })
			pw, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "FAKE_test"})
			require.NoError(t, err)
			for _, alias := range []string{"recall:⟦PW:a", "D⟧.test"} {
				h, addErr := v.Register(t.Context(), vault.Entry{Type: token.KEY, Value: `"` + alias + `"`})
				require.NoError(t, addErr)
				again, addErr := v.Register(t.Context(), vault.Entry{Type: token.KEY, Value: alias})
				require.NoError(t, addErr)
				require.Equal(t, h, again)
			}
			f := fixture{t: t, cfg: cfg, v: v}
			x := exchange{path: resp, reply: `{}`}
			got := f.sends(x, "recall:FAKE_test now", "see FAKE_test.test", "recall:"+pw+" now")
			requireSent(t, []string{"recall:" + pw + " now", "see " + pw + ".test", "recall:" + pw + " now"}, got)
		})
	}
}

func TestSpellingEncodingRequiresExplicitAddition(t *testing.T) {
	deep := "%" + strings.Repeat("25", 400)
	for _, pair := range [][3]string{
		{"KEY", `"54321"`, "54321"},
		{"PHONE", "1-202-555-0175", "1.202.555.0175"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			f := setup(t)
			for _, value := range pair[1:] {
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.Type(pair[0]), Value: value})
				require.NoError(t, err)
			}
			x := exchange{path: resp, mode: "restore", reply: `{}`}
			sample := "sample " + deep + "41"
			requireSent(t, []string{sample}, f.sends(x, sample))
			if pair[0] == "PHONE" {
				_, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: pair[2]})
				require.NoError(t, err)
				f.refuses(x, sample)
				f.refuses(x, "call "+deep+"31.202.555.0175 today")
				f.refuses(x, "call "+deep+"5Cu0031.202.555.0175 today")
				f.refuses(x, "call 1 202 555 0175; "+sample)
			}
		})
	}
}
