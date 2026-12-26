package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func TestPasswordPositionAndReplay(t *testing.T) {
	for _, tc := range []struct{ before, value, after string }{
		{"mysql --password=", "Reset!", " -u user"},
		{"mysql --password=", "change", " -u user"},
		{"비번은 ", "Tiger#2024", " 기억해"},
		{"비밀번호: ", "1357", " 알려주지 마"},
		{"pw ", "chestnut", ""},
		{"pw ", "a1", ""},
		{"password is ", "chestnut", ""},
		{"비번은 ", "chestnut", ""},
		{"비밀번호: ", "chestnut", ""},
		{`비번은 "`, "two words", `"`},
		{`비밀번호: "`, "lower case", `"`},
		{`비밀번호: "`, "봄바람", `"`},
		{"Authorization: Bearer ", "chestnut", ""},
		{"Authorization: Basic ", "YTpi==", ""},
		{`{"password":"`, "p@$w0rd", `"}`},
		{`{"password":"`, "a$bc92", `"}`},
		{`DB_PASSWORD: "`, "a$bc92", `"`},
		{"postgres://user:", "foo$val99", "@host"},
		{"pw ", "a$bc92", ""},
	} {
		text := tc.before + tc.value + tc.after
		t.Run(text, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			first, err := f.e.Mask(ctx, "", engine.UserInput, text)
			require.NoError(t, err)
			entries, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, entries, 1, first.Text)
			require.Equal(t, token.PW, entries[0].Type)
			h := entries[0].Token
			require.Equal(t, tc.before+h+tc.after, first.Text)
			next, err := f.e.Mask(ctx, "", engine.UserInput, tc.value)
			require.NoError(t, err)
			require.Equal(t, h, next.Text)
		})
	}
}

func TestPasswordDocumentationAndReferencesStayUnregistered(t *testing.T) {
	for _, text := range []string{
		"password is not valid.", "password is case sensitive.", "pw help page",
		"Use `mysql --password ghp_xxx` as an example.", "ghp_xxx",
		"Use --password to authenticate.", "Use --password for login.", "This is --password documentation.",
		"Try `mysql --password chestnut` here.", `mysql --password "${{ secrets.X }}"`,
		"--password ${PASSWORD:-unset}", "--password ${PASSWORD:=other}", "--password ${PASSWORD-unset}",
		`{"password":"${{ secrets.X }}"}`, `password: "${{ secrets.X }}"`, `PW="${{ secrets.X }}"`,
		`pw "${{ secrets.X }}"`, `postgres://app:${{ secrets.X }}@db`, `Authorization: Bearer "${{ secrets.X }}"`,
		`--password "prefix$NAME"`, `DB_PASSWORD=prefix$NAME`,
	} {
		t.Run(text, func(t *testing.T) {
			f := setup(t)
			for _, input := range []string{text, "Send to John tomorrow. Do not log this."} {
				got, err := f.e.Mask(t.Context(), "", engine.UserInput, input)
				require.NoError(t, err)
				require.Equal(t, input, got.Text)
			}
			list, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Empty(t, list)
		})
	}
}
