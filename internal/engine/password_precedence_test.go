package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestCredentialPrecedenceAndReplay(t *testing.T) {
	for _, tc := range []struct {
		text, value string
		kind        token.Type
	}{
		{"export DB_PASSWORD=Frost88 API_KEY=Thyme7798Q", "Frost88 API_KEY=Thyme7798Q", token.PW},
		{"export API_KEY=Lake99 DB_PASSWORD=Stone99", "Lake99 DB_PASSWORD=Stone99", token.KEY},
		{"export API_KEY=Amber98&&DB_PASSWORD=Cloud86 ./job", "Amber98&&DB_PASSWORD=Cloud86 ./job", token.KEY},
		{"export DB_PASSWORD=Juniper97&&API_KEY=Jasmine98", "Juniper97&&API_KEY=Jasmine98", token.PW},
		{"API_KEY=Brick7>Oak93", "Brick7>Oak93", token.KEY},
		{"SECRET_BYPASS=Willow76", "Willow76", token.KEY},
		{"DB_PASSWORD=-Tango93", "-Tango93", token.PW},
		{"DB_PASSWORD=secret", "secret", token.PW},
		{"DB_PASSWORD_FILE=Birch77", "Birch77", token.PW},
		{"DB_PASSWORD=Cedar88#comment", "Cedar88", token.PW},
		{"export DB_PASSWORD=changeme; echo ok", "changeme; echo ok", token.PW},
		{"DB_PASSWORD=xxx;echo ok", "xxx;echo ok", token.PW},
		{"DB_PASSWORD=changeme node app.js", "changeme node app.js", token.PW},
		{"Use `mysql --password ghp_xxx` as an example.", "ghp_xxx", token.KEY},
		{"ghp_xxx", "ghp_xxx", token.KEY},
		{"sk-proj-xxxx", "sk-proj-xxxx", token.KEY},
		{"postgres://admin:changeme@db.site:123/app", "changeme@db.site", token.PW},
		{`{"password":"-Tango94"}`, "-Tango94", token.PW},
		{"Authorization: Bearer -Tango95", "-Tango95", token.PW},
		{"mysql --password=-Tango96 -u root", "-Tango96", token.PW},
		{"password: -Tango97", "-Tango97", token.PW},
		{"postgres://u:-Tango98@h/db", "-Tango98", token.PW},
		{"mysql --password Reset!", "Reset!", token.PW},
		{"mysql --password Lemon85!", "Lemon85!", token.PW},
		{"mysql --password Lemon85.", "Lemon85.", token.PW},
		{"client --password Mango81.", "Mango81.", token.PW},
		{"acme --password Lemon85!", "Lemon85!", token.PW},
		{`mysql --password "-Lime79"`, "-Lime79", token.PW},
		{`curl -H "Authorization: Bearer -6uWNxm3" https://svc`, "-6uWNxm3", token.PW},
		{"비밀번호: -Cloud93", "-Cloud93", token.PW},
		{"pw Cedar74야", "Cedar74", token.PW},
		{"pw Elm27입니다", "Elm27", token.PW},
		{"비번은 Birch42이에요", "Birch42", token.PW},
		{"비밀번호: Crane74예요", "Crane74", token.PW},
		{"비번은 Cedar83이고 아이디는 admin", "Cedar83", token.PW},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			got, err := f.e.Mask(ctx, "", engine.UserInput, tc.text)
			require.NoError(t, err)
			entries, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, entries, 1, got.Text)
			require.Equal(t, tc.kind, entries[0].Type)
			h := entries[0].Token
			require.Equal(t, strings.Replace(tc.text, tc.value, h, 1), got.Text)
			replay, err := f.e.Mask(ctx, "", engine.UserInput, tc.value)
			require.NoError(t, err)
			require.Equal(t, h, replay.Text)
		})
	}
}

func TestContextCannotWidenRegisteredMatches(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"비번은 Amber74예요", "비번은 ~예요"},
		{`{"password":"preAmber74post"}`, `{"password":"pre~post"}`},
		{`{"password":"pre\u0041mber74post"}`, `{"password":"pre~post"}`},
	} {
		t.Run(tc.input, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: "Amber74"})
			require.NoError(t, err)
			got, err := f.e.Mask(ctx, "", engine.UserInput, tc.input)
			require.NoError(t, err)
			require.Equal(t, strings.Replace(tc.want, "~", h, 1), got.Text)
			entries, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, entries, 1)
		})
	}
}
