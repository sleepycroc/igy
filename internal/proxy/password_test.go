package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func TestPasswordMemberBesideNumber(t *testing.T) {
	for _, tc := range []struct{ doc, value string }{
		{`{"password":"Hazel7Q","n":1}`, "Hazel7Q"},
		{`{"pass\u0077ord":"Lavender77","n":3}`, "Lavender77"},
		{`{"n":3,"\u0070ass\u0077ord":"Lilac78"}`, "Lilac78"},
		{`{"password":"[95317]","n":2}`, "[95317]"},
		{`{"password":"[84206]"}`, "[84206]"},
		{`{"n":11,"password":"Spruce8M"}`, "Spruce8M"},
		{`{"n":2E-03,"nested":{"db_password" : "Cedar9R"}}`, "Cedar9R"},
		{`{"n":1,"password":"fake\u0041Breeze"}`, `fake\u0041Breeze`},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+"/"+tc.value, func(t *testing.T) {
				// No seed values: the discovery must not depend on a saved
				// structural spelling forcing the entire document to text.
				group := wireGroup{Mode: mode, checkVault: true}
				for _, text := range []string{tc.doc, tc.value} {
					body := fmt.Sprintf(`{"model":"fake","messages":[{"role":"user","content":%q}]}`, text)
					group.Rows = append(group.Rows, wireCase{Path: chat, Input: body})
				}
				got := group.capture(t, wireConfig(t))
				for i, want := range []string{strings.Replace(tc.doc, tc.value, "⟦PW:#0⟧", 1), "⟦PW:#0⟧"} {
					require.NotEmpty(t, got[i])
					content, _ := splitNotices(userContents(t, got[i])[0])
					require.Equal(t, want, content)
				}
			})
		}
	}
}
