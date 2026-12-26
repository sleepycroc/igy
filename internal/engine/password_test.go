package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func TestPasswordIndependentReplay(t *testing.T) {
	for _, tc := range []struct {
		text, password, other string
		kind                  token.Type
	}{
		{`env DB_PASSWORD=Frost88 API_KEY=Thyme7798Q`, "Frost88", "Thyme7798Q", token.KEY},
		{`env API_KEY=Lake99 DB_PASSWORD=Stone99`, "Stone99", "Lake99", token.KEY},
		{`env API_KEY=Amber98&&DB_PASSWORD=Cloud86 ./job`, "Cloud86", "Amber98", token.KEY},
		{`env DB_PASSWORD=Juniper97&&API_KEY=Jasmine98`, "Juniper97", "Jasmine98", token.KEY},
		{`{"stdout":"[INFO] PASSWORD=\"Star90\"\nDB_PASSWORD=\"Pear91\""}`, "Star90", "Pear91", token.PW},
		{`postgres://user:Gold82@host1/x,postgres://user:Gray83@host2/y`, "Gold82", "Gray83", token.PW},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			first, err := f.e.Mask(ctx, "", engine.UserInput, tc.text)
			require.NoError(t, err)
			pw, err := f.v.Lookup(ctx, token.PW, tc.password)
			require.NoError(t, err)
			other, err := f.v.Lookup(ctx, tc.kind, tc.other)
			require.NoError(t, err)
			require.NotEqual(t, pw, other)
			require.Equal(t, strings.NewReplacer(tc.password, pw, tc.other, other).Replace(tc.text), first.Text)
			replay, err := f.e.Mask(ctx, "", engine.UserInput, tc.other+" "+tc.password)
			require.NoError(t, err)
			require.Equal(t, other+" "+pw, replay.Text)
			entries, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, entries, 2)
		})
	}
}

func TestPasswordPositionAndReplay(t *testing.T) {
	for _, tc := range []struct{ before, value, after string }{
		{"client --password ", "-8zH92", ""},
		{"pw ", "Cedar74", "임"},
		{"pw ", "Cedar75", "인데"},
		{"pw ", "Alder22", "를 사용해"},
		{"비밀번호: ", "초록달빛", ""},
		{"비번은 ", "다람쥐", ""},
		{"비번은 ", "초록달빛", "이에요."},
		{"pw: ", "가을하늘", "임!"},
		{"export DB_PASSWORD = ", "Fig92", ""},
		{"export DB_PASSWORD=", "long plain phrase", " # note"},
		{"DB_PASSWORD=", "Ivy44||Yew55", ""},
		{`PASSWORD="`, "-Tango93", `"`},
		{"DB_PASSWORD=", "Fir42;echo ok", ""},
		{"DB_PASSWORD=", "Thyme83 node app.js", ""},
		{"DB_PASSWORD=", "Petal92 npm start", ""},
		{"DB_PASSWORD=", "Maple99 python3 manage.py migrate", ""},
		{"?password=", "Mint91", ""},
		{"/login?password=", "Mint92", ""},
		{`curl -u admin:"`, "Sky Blue92", `" https://server`},
		{`curl -u admin:'`, "Red Blue91", `' https://server`},
		{"curl -uadmin:", "Oak922", " https://server"},
		{"db:\n  password:\n    ", "Jade67", ""},
		{"db:\n  password: |-\n    ", "First93\n    Second94", ""},
		{`password: '`, `Moss''Leaf71`, `'`},
		{`{"pass\u0077ord":"`, "Lavender77", `","n":3}`},
		{`const credentials = {"password": '`, "Sage88", `'};`},
		{`db: {"password": `, "Redwood94", `}`},
		{"export DB_PASSWORD=", "Topo111; echo ok", ""},
		{"DB_PASSWORD=", "Birch81 psql", ""},
		{"DB_PASSWORD=", "Maple82 docker compose up", ""},
		{"mysql --password=", "#Rose77", " -u root"},
		{"mysql --password=", "Rose78", " -h example -u root"},
		{"mysql --password='", "Rose`75", "' -u root"},
		{"pw `", "Hazel81", "`"},
		{"비번은 `", "Peach80", "`야"},
		{`"password": `, "Lilac71", ""},
		{"{\"password\"\n: \"", "Lilac73", `"}`},
		{`{"password":"`, "[Oak95317]", `"}`},
		{`{"stdout":"[INFO] DB_PASSWORD=`, "Gull88", `","code":0}`},
		{"curl -u admin:", "Fir24", " https://api.internal/x"},
		{"<password>", "Fir30", "</password>"},
		{"https://api.internal/login?user=bob&password=", "Fir31", "&x=1"},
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
		{"비번은 ", "hunter2", " 이고 아이디는 admin"},
		{"비번은 ", "hunter2", "야."},
		{"mysql --password=", "Reset!", " -u user"},
		{"mysql --password=", "Change", " -u user"},
		{"--password ", "Tru", ""},
		{"비번은 ", "Tiger#2024", " 기억해"},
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
		`{"password":"[95317]"}`, `{"password":":true","ok":true}`, `{"password":"[42]","n":[42]}`,
		"client --db-password -984213", "비번은 1234 정책에 따라", "비밀번호: 1357 알려주지 마",
		"client --password -v", "client --password --verbose", "client --password -abc",
		"pw xxx임", "비번은 $VAR인데", "비밀번호: changeme라고", "pw ****임", "비번은 <your-password>임",
		"pw xxx를 입력해", "비밀번호는 다음 화면에서 바꿔요", "비밀번호는 보안상 알려줄 수 없어요",
		"env DB_PASSWORD=xxx;echo ok", "env DB_PASSWORD=changeme node app.js",
		"env DB_PASSWORD=changeme; echo ok", "env DB_PASSWORD=****; echo ok", "curl -u admin",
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
		"pw changeme!", "pw ****!", "pw ${DB_PASSWORD}!",
		"pw xxx입니다", "pw changeme입니다", "pw ****야", "비번은 <your-password>예요", "비번은 $VAR예요",
		"password is not valid.", "password is case sensitive.", "pw help page",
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
