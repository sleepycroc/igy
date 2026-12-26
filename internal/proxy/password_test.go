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
		{`{"password":"[Oak95317]","n":2}`, "[Oak95317]"},
		{`{"password":"[Oak84206]"}`, "[Oak84206]"},
		{`{"n":11,"password":"Spruce8M"}`, "Spruce8M"},
		{`{"n":2E-03,"nested":{"db_password" : "Cedar9R"}}`, "Cedar9R"},
		{`{"n":1,"password":"fakeABreeze"}`, `fakeABreeze`},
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

func TestPasswordMemberPreservesInnerCredential(t *testing.T) {
	for _, tc := range []struct{ doc, value, handle string }{
		{`{"password":"API_KEY=Frost88","n":9}`, "Frost88", "⟦KEY:unknown_#0⟧"},
		{`{"password":"API_KEY=Frost88"}`, "Frost88", "⟦KEY:unknown_#0⟧"},
		{`{"password":"DB_PASSWORD=Iris93","n":9}`, "Iris93", "⟦PW:#0⟧"},
		{`{"password":"DB_PASSWORD=Iris93"}`, "Iris93", "⟦PW:#0⟧"},
		{`{"password":"SECRET_BYPASS=Willow76","n":9}`, "Willow76", "⟦KEY:unknown_#0⟧"},
		{`{"password":"SECRET_BYPASS=Willow76"}`, "Willow76", "⟦KEY:unknown_#0⟧"},
		{`{"password":"API_KEY=Frost88 rose","n":9}`, "Frost88 rose", "⟦KEY:unknown_#0⟧"},
		{`{"password":"API_KEY=Frost88 rose"}`, "Frost88 rose", "⟦KEY:unknown_#0⟧"},
		{"client --password Raven73\nAPI_KEY=Raven73", "Raven73", "⟦KEY:unknown_#0⟧"},
		{"Authorization: Bearer Aspen89\nAPI_KEY=Aspen89", "Aspen89", "⟦KEY:unknown_#0⟧"},
		{"{\"password\":\"Daisy76\"}\nSECRET_BYPASS=Daisy76", "Daisy76", "⟦KEY:unknown_#0⟧"},
		{"client --password Kelp95\nTOKEN=Kelp95", "Kelp95", "⟦KEY:unknown_#0⟧"},
		{"API_KEY=Raven73\nclient --password Raven73", "Raven73", "⟦KEY:unknown_#0⟧"},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+"/"+tc.doc, func(t *testing.T) {
				group := wireGroup{Mode: mode, checkVault: true}
				for _, text := range []string{tc.doc, "bare " + tc.value} {
					group.Rows = append(group.Rows, wireCase{Path: chat, Input: fmt.Sprintf(
						`{"model":"fake","messages":[{"role":"user","content":%q}]}`, text)})
				}
				got := group.capture(t, wireConfig(t))
				for i, want := range []string{strings.ReplaceAll(tc.doc, tc.value, tc.handle), "bare " + tc.handle} {
					require.NotEmpty(t, got[i])
					content, _ := splitNotices(userContents(t, got[i])[0])
					require.Equal(t, want, content)
				}
			})
		}
	}
}
