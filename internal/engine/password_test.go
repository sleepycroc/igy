package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func TestPasswordPositionAndReplay(t *testing.T) {
	for _, tc := range []struct{ before, value, after string }{
		{"docker run -e DB_PASSWORD=", "Fjord77", " app"},
		{"export PGPASSWORD=", "lantern9", ""},
		{"PGPASSWORD=", "lantern8", " psql -h db"},
		{"pw는 ", "orchid9", "야"},
		{"docker run --env 'DBPASS=", "red bird", "' image"},
		{"pw은 ", "cedar7", "입니다."},
		{"pw: ", "poppy7", "야"},
		{"mysql -u a --password ", "orchard", " mydb"},
		{"I ran `mysql --password=", "Plum9", " -u root` and got an error."},
		{"Run `psql --password ", "Quartz7", " db` now."},
		{"Then try --password ", "Quartz7", " again."},
		{"Try `mysql --password ", "chestnut", "` here."},
		{"I ran `curl -H \"Authorization: Bearer ", "Lime9", "\" https://localhost` and got a 403."},
		{"client --password ", "recovery", " --user admin"},
		{"mysql --password ", "never", " -u admin"},
		{"mysql --password ", "help", " -u admin"},
		{"mysql --password ", "plumtree", " app"},
		{"mysql -u root --password ", "orchard", " mydb"},
		{"--password ", "Reset", ""},
		{"password is ", "chestnut", " for staging"},
		{"My password is ", "chestnut", " please use it to log in."},
		{"password is ", "Tiger#2024", " now"},
		{"비번은 ", "1234", " 정책에 따라"},
		{"비번은 ", "hunter2", " 이고 아이디는 admin"},
		{"비번은 ", "hunter2", "야."},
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
		"docker run -e DB_PASSWORD=${DB_PASSWORD} app", "PGPASSWORD=$PASSWORD psql -h db",
		"env MYSQLPASSWD=changeme mysql", "pw는 8 글자 이상", "pw은 변경", "pw는 changeme야",
		"`mysql --password chestnut` is an example command.", "For example: mysql --password hunter2",
		"e.g. --password=hunter2", "The password is stored in the vault.", "The password is hashed before saving.",
		"Your password is missing.", "--password takes a single argument.", "--password expects a string.",
		"Use `mysql --password chestnut` as an example.", "The password is sent over HTTPS.",
		"Your password is 8 characters long.", "--password specifies the password for authentication.",
		"비밀번호는 8 글자 이상이어야 합니다.", "비밀번호: 8자리", "pw 1234 자리 이상",
		"password is wrong!", "Your password is INVALID.", "The password is incorrect!", "The password is required!",
		"See the --password documentation.", "This is the --password documentation.",
		"pw changeme!", "pw ****!", "pw ${DB_PASSWORD}!", "sk-proj-xxxx",
		"password is not valid.", "password is case sensitive.", "pw help page",
		"Use `mysql --password ghp_xxx` as an example.", "ghp_xxx",
		"Use --password to authenticate.", "Use --password for login.", "This is --password documentation.",
		`mysql --password "${{ secrets.X }}"`,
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
