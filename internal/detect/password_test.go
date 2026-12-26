package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

func TestPasswordContext(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ before, value, after string }{
		{"client --password ", "hunter2", " --verbose"},
		{`{"msg":"--password \"`, `two words`, `\" -h host"}`},
		{`{"msg":"--password=\"`, `Oak72`, `\""}`},
		{`pw \"`, `Oak73`, `\"`},
		{`Authorization: Bearer \"`, `Oak74`, `\"`},
		{"--password=", "q", ""},
		{"--passwd '", "two words", "'"},
		{"--pass ", "opaque", "; echo ok"},
		{`--db-password="`, "a#b", `"`},
		{"Authorization: Bearer ", "opaque", ""},
		{"Proxy-Authorization: Basic ", "YTpi==", "\r\n"},
		{`curl -H "Authorization: Bearer `, "abc.def", `" https://host`},
		{`{"password": "`, `abc7`, `", "id": 1}`},
		{`{"pw":"`, "opaque", `"}`},
		{"{\"password\":\n  \"", "alpha", "\"}"},
		{`{pwd: '`, "abc", `'}`},
		{`{"db_password":"`, "abc", `"}`},
		{"DB_PASSWORD: ", "opaque", " # comment"},
		{"users:\n  - passwd: ", "q", "\n"},
		{"DB_PASSWORD=", "opaque", ""},
		{"export DB_PASSWD_PROD='", " a # b ", "' # note"},
		{"PW=", "abcd next", ""},
		{"DB_PASSWORD=", "Purple,Star9", ""},
		{"DB_PASSWORD=", "Evening;Rain7", ""},
		{"DB_PASSWORD=", "long plain phrase", " # comment"},
		{"DB_PASSWORD=", "Top]Span9", ""},
		{"DB_PASSWORD=", "White}Star", ""},
		{"DB_PASSWORD=", "Blue", "#2026"},
		{"DB_PASSWORD: ", "Blue#2026", ""},
		{"DB_PASSWORD: ", "Blue#2026", " # quoted?"},
		{"DB_PASSWORD: ", "Purple,Star9", ""},
		{"--password ", "abc1,snow2", " && next"},
		{"(--password ", "a(b)c", ")"},
		{"{password: ", "abc1", ", n: 1}"},
		{"postgres://app:", "S3cr3t!", "@db:5432/x"},
		{"https://user:", "hunter2", "@db/path"},
		{"https://user:", "alpha", "@db/path/@user"},
		{"비번은 ", "hunter2", "야."},
		{"비번: ", "hunter2", "로 로그인해"},
		{"비밀번호는 ", "hUntEr", "입니다!"},
		{"비밀번호: ", "ab!cd", " 써봐"},
		{"패스워드는 ", "abcd_ef", ","},
		{"pw ", "abcd1", ")"},
		{"pw: ", "hunter2", "?"},
		{"password is ", "hunter2", "."},
	} {
		text := tc.before + tc.value + tc.after
		t.Run(text, func(t *testing.T) {
			require.Equal(t, []detect.Finding{{
				Type: detect.Password, Start: len(tc.before), End: len(tc.before + tc.value),
			}}, contextual(text, detect.Options{}))
		})
	}
}

func TestPasswordExclusions(t *testing.T) {
	t.Parallel()
	check := func(text string) {
		t.Run(text, func(t *testing.T) {
			require.Empty(t, detect.ContextCandidates(text, detect.Options{}))
		})
	}
	for _, text := range []string{
		`{"msg":"--password=\"A\\B77\""}`, `{"msg":"{\"cmd\":\"--password \\\"Oak72\\\"\"}"}`,
		`{"password": "ab\"cd\\ef", "id": 1}`, `{"password":"4111111111111112"}`, "비밀번호는 1234 정책에 따라",
		"--password-file path", "--password-stdin input", "--passwordless mode",
		"--password --verbose", "-p 5432", "--password", "--password=''", "PASSWORD=",
		`--password \`, `--password \\`, `--password \"\"`, `--password \"\\\\\"`,
		`--password "\\\""`, `pw \"xxx\"`, `--password \"${DB_PASSWORD}\"`,
		`{"password":"\u005c"}`, `{"password":"\n\t"}`, `{"password":"\u0022"}`,
		`env API_KEY=\\`, `--password \"\u005c\"`, `--password \"\u0078xx\"`,
		`--password \"x\"`, `--password \"changeme\"`, `--password \"$PASSWORD\"`,
		`{"msg":"{\"cmd\":\"--password \\\"xxx\\\"\"}"}`,
		"--password -v", "--password # no value", "password:\nnext: unrelated",
		"db://app:abc@/missing-host", "password: {}", "password: []",
		`{"password":true}`, `{"password":false}`, `{"password":null}`,
		`{"password":2E-03}`, `{"password":-0}`, `{"password":42}`,
		`{"FAKE-opaque-password":"v"}`,
		"Use the `--password` flag to sign in.", `--password "$PW"`,
		"mysql://user@host", "https://example.com/@user", "https://host/path:a@b",
		"password: must be 8+ chars", "password: # unset", "password: |",
		"비밀번호는 8자 이상이어야 해요", "비밀번호를 잊어버렸어요", "pw 변경 방법", "pw: 변경",
		"password is wrong", "password reset link", "이걸로 로그인해: hunter2",
		"비번은 한글로만 작성하세요", "[[pw: hunter2]]", "compass: north",
		"비밀번호는 다음 화면에서 바꿔요", "비밀번호는 12자 이상입니다", "비번은 8글자 이상",
		"비밀번호는 1234글자 이상", "pw: 1234자리 이상",
		"pw reset", "password is incorrect", "password is required", "pw is too short",
	} {
		check(text)
	}
	for _, value := range []string{
		"<your-password>", "xxx", "****", "ChangeMe", "change_me", "YOUR_PASSWORD",
		"placeholder", "replace_me", "replace-me", "password", "passwd", "secret",
		"Example", "sample", "dummy", "foo", "bar", "test", "mypassword", "YourPassword",
		"...", "•••", "⟦PW:abcd1⟧", "sk-...xxxx", "ghp_xxx", "${DB_PASSWORD}", "$PASSWORD", "%PASSWORD%",
	} {
		for _, form := range []string{
			"--password VALUE", "--password=VALUE", "Authorization: Bearer VALUE",
			`{"password":"VALUE"}`, "DB_PASSWORD: VALUE", "DB_PASSWORD=VALUE",
			"postgres://app:VALUE@db", "비번은 VALUE",
		} {
			check(strings.Replace(form, "VALUE", value, 1))
		}
	}
}

func TestProviderTemplatePreservesKeyDiagnostics(t *testing.T) {
	full := "ghp_" + strings.Repeat("Ab7", 11) + "xXx"
	for _, prefix := range []string{"", "Authorization: Bearer ", "--password ", "DB_PASSWORD="} {
		for _, key := range []string{"ghp_xxx", "ghp_xxz", full, full[:len(full)-1] + "z", "ghp_aQb9Lw5mULY7DaG3kB2cMpR5sTnZ8Ef6vXXX"} {
			text := prefix + key
			got := detect.Detect(text, detect.Options{})
			require.Len(t, got, 1, text)
			require.Equal(t, detect.Key, got[0].Type)
			require.Equal(t, key, text[got[0].Start:got[0].End])
			require.Equal(t, len(key) < len(full), got[0].Status.Truncated)
			require.Equal(t, len(key) == len(full), got[0].Status.ExpectedLength)
		}
	}
}
