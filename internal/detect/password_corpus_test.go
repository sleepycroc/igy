package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

// Hook and proxy inputs from the #33 reviews, deduplicated across
// versions and modes. Bars mark exactly the password bytes to protect.
// The proxy separately owns exclusion of numeric JSON tokens.
func TestPasswordReviewCorpus(t *testing.T) {
	t.Parallel()
	const key = `ghp_Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7xXx`
	for _, marked := range []string{
		key,
		`{"password":"AB33","note":"A\u004233"}`, `{"password":"AB33","note":"A%4233"}`,
		`{"password":"AB33","AB33":"note"}`, `{"password":"AB33","note":"preAB33"}`,
		`{"password":"AB33","note":"AB33후"}`, `{"password":"AB33","note":"AB33"}`,
		`{"password":"|AB33|","db_password":"|AB33|"}`, `{"password":":true","ok":true}`,
		`{"password":"[true]","n":[true]}`, `{"password":"[false]"}`, `{"password":"[null]"}`,
		`{"password":"[1,2]"}`, `{"password":":1e5"}`, `{"password":"e3"}`,
		`--password 'pw cha'`, `--password 'eme more'`, `--password '|pw ch|'`,
		`--password '|me more|'`, `--password '|code Cha|'`, `--password 'pw xxx'`,
		`{"password":"u0042","note":"\u0042"}`, `{"password":"A/B33","note":"A\/B33"}`,
		`--password xxx, next`, `client --password xxx.`, `--password changeme, next`, `--password xxx]`,
		`client --password |secret!|`, `client --password "xxx,"`,
		"--password xxx\u00a0--dry-run", "--password changeme\u00a0--dry-run",
		"--password must\npassword: must be 8+ chars", "--password your\n--password <your-password>",
		`client --password |-8zH92|`, `client --db-password -984213`, `mysql --password -Tango93`,
		`client --password -v`, `client --password --verbose`, `client --password -abc`,
		`client --password |-a_b|`, `client --password |--8abc|`, `client --password="|-abc|"`,
		`pw |Cedar74|임`, `pw |Cedar75|인데`, `비번은 |Maple93|인데`, `비밀번호: |Cedar91|라고`,
		`pw |Alder22|를 사용해`, `pw: |pearl17|로써`, `pw |Pine97|임!`, `비번은 |Birch73!|야`,
		`pw xxx임`, `비번은 $VAR인데`, `비밀번호: changeme라고`, `pw ****임`, `비번은 <your-password>임`,
		`비번은 ${VAR}임`, `pw xxx로`, `mysql --password "|-Tango93|"`, `client --password=|-8zH92|`,
		`mysql --password -v`, `mysql --password --verbose`, `mysql --password |Az83| -h example`,
		`curl -H "Authorization: Basic |VGVzdFN0cmluZw==|" https://host`,
		`{"status":true,"nested":{"password":"|Oak7!7|","a":2}}`, `DB_PASSWORD: |Fig88|`, `export DB_PASSWORD=|Fig88|`,
		`scheme://user:|River79|@host:8020/p`, `client --password |hunter2|`, `비번은 |Cactus84|야`,
		`비번은 |Pine87|이야`, `pw |Sun9|이야`, `mysql --password "|Sky Blue|"`,
		`mysql --password '|Moon$R91|'`, `mysql --password <your-password>`,
		`pw xxx를 입력해`, `pw ${VAR}인데`, `pw: %TOKEN%라고`,
		`비밀번호: |초록달빛|`, `비번은 |다람쥐|`, `pw |단풍|야!`, `pw: |초록달빛|이에요.`,
		`비번은 |다람쥐|인데`, `비번은 |초록달빛|입니다`, `pw |초록달빛|이고`, `pw |초록달빛|임`,
		`비번은 다음 단계에서 바꿔요`, `pw: 8자리`, `pw 10글자 이상`, `pw 8 글자 이상`,
		`[INFO] PASSWORD="|firstFake208zz|"`,
		`{"stdout":"[INFO] PASSWORD=\"|firstFake214zz|\"\nAPI_KEY=\"|KEY:secondFake214xy|\""}`,
		`{"stdout":"[DEBUG] PASSWORD=\"|漢字xyzABC238a|\""}`,
		`docker run -e DB_PASSWORD=|Fjord77| app`, `export PGPASSWORD=|lantern9|`,
		`PGPASSWORD=|lantern8| psql -h db`, `PGPASSWORD=|lantern9| psql -h db`, `pw는 |orchid9|야`,
		`docker run --env MYSQLPASSWD=|Red#9,Blue| image`, `docker run --env=DBPASS=|juniper| image`,
		`env PGPASSWORD="|blue sky|" psql`, `run DB_PASSWORD=|a,b]| here`, `DB_PASSWORD=|Juniper9 client --quiet|`,
		`env DBPASS=|first| MYSQLPASSWD=|second| client`, `MYSQLPASSWD=|orange| mysql`,
		`docker run -e 'DB_PASSWORD=|red bird|' app`, `docker run -e DB_PASSWORD="|red bird|" app`,
		`env MODE="a # b" PGPASSWORD=|mango9| psql`, `env DB_PASSWORD="|a # b|" DBPASS=|berry9| app`,
		`export PGPASSWORD=|mango9| DB_PASSWORD=|berry9|`, `export DB_PASSWORD=|mango9 PGPASSWORD=berry9|`,
		`if password=="hunter2":`, `export DB_PASSWORD=|long plain phrase| # note`,
		`export DB_PASSWORD="|long plain phrase|" # note`,
		"DB_PASSWORD=|blue\tclient --quiet|", `PGPASSWORD=${PGPASSWORD} psql`, `env DB_PASSWORD=xxx app`,
		`export MYSQLPASSWD=|blue#berry| # note`, `env DB_PASSWORD=$PASSWORD app`, `export PGPASSWORD=${DB_PASSWORD}`,
		`docker run --env DBPASS=**** image`, `DB_PASSWORD_FILE=|/tmp/secret|`, `--password-file=/tmp/secret`,
		`docker run -e DB_PASSWORD= app`, `# DB_PASSWORD=unused`, `pw은 |cedar7|입니다.`, `pw: |poppy7|야`,
		`pw는 8 글자 이상`, `pw은 변경`, `pw는 changeme야`, `pw는 ${PASSWORD}`,
		`sudo mysql --password |Birch8| -h db`, `mysql -h db -P 3306 --password |birchwood|`,
		"```\nmysql --password |cobalt2|\n```", "Here is the command: `mysql --password |cobalt3|`",
		`Please run mysql --password |Maple4x| for me.`, `Can you run --password=|Ember55| on staging?`,
		`The --password flag is required.`, "The `--password` option is deprecated.", `Set the password with --password <value>.`,
		`Pass the password via --password, for example --password hunter2.`, `Password is changed every 90 days.`,
		`The password is case sensitive.`, `Your password is being reset.`, `The password is |Granite!8| for the demo.`,
		`password is |sunflower|`, `pw: |Orchid#9|`, `비밀번호 바꿨어요`, `비밀번호는 |orchid9| 입니다`,
		`비밀번호는 보안상 알려줄 수 없어요`, `비번 알려줘`, `DB 비밀번호: |Cedar!77|`, `접속 비번은 "|big blue sky|"`,
		`{"user":"a","password":"|Juniper3|","port":5432}`, `password: "must be 8+ chars"`, `api_password: ${{ secrets.DB }}`,
		`url: https://admin:|EMAIL:Hemlock5@db.internal|/x`, `See https://example.com/docs#password for details.`,
		`Authorization: Bearer ${TOKEN}`, `Authorization: Bearer <token>`,
		`mysql -u a --password |orchard| mydb`, `mysql -u a --password |Orchard93| mydb`,
		"I ran `mysql --password=|Plum9| -u root` and got an error.",
		"Run `psql --password |Quartz7| db` now.", `Then try --password |Quartz7| again.`,
		"`mysql --password chestnut` is an example command.", `For example: mysql --password hunter2`,
		`e.g. --password=hunter2`, `The password is stored in the vault.`, `The password is hashed before saving.`,
		`Your password is missing.`, `--password takes a single argument.`, `--password expects a string.`,
		`--password specifies the password for authentication.`, `The password is sent over HTTPS.`,
		`Your password is 8 characters long.`, `password is 8 for staging.`,
		"I ran `curl -H \"Authorization: Bearer |Lime9|\" https://localhost` and got a 403.",
		"Run `--password |stored|` here.", "Run `--user a` then --password stored.",
		"Try `--password=Plum9` and `--password Oak7` as examples.",
		"Example: `--password=Plum9`. Now use --password |Oak7| instead.",
		"pw |iris|. For instance, pw daisy.", "Sample: pw daisy\npw |iris|",
		`예시: 비번은 다람쥐99`, `예를 들어 password is cherry`, `예: --password=Pear7`, `Such as pw maple`,
		`The password is READABLE.`, `password is |Stored|.`, `password is |seed|.`, `password is |hashed2|.`,
		`pw |stored|`, `비번은 |stored|`, `mysql --password |stored| db`, `--password=|stored|`,
		`Use --password stored here.`, `--password sets your credential.`, `--password takes that value.`,
		`Client -u a --password |stored| db.`, `Client --password |stored| db --user a.`,
		`Client --password stored db`, `Tools/mysql --password |stored| db`, `--password |stored| db`,
		`--password |hunter2|`, `--password=|hunter2|`, `--password |Reset|`,
		`client --password |recovery| --user admin`, `mysql --password |never| -u admin`,
		`mysql --password |help| -u admin`, `postgres://app:|S3cr3t!|@db:5432/x`,
		`비번은 |hunter2|야.`, `비번은 1234 정책에 따라`, `비번은 |hunter2| 이고 아이디는 admin`,
		`password is |chestnut| for staging`, `My password is |chestnut| please use it to log in.`,
		`password is |Tiger#2024| now`, `DB_PASSWORD=${DB_PASSWORD}`, `mysql --password $PASSWORD`,
		`password: changeme`, `{"password": "****"}`, `비밀번호는 8 글자 이상이어야 합니다.`,
		`비밀번호: 8자리`, `pw 1234 자리 이상`, `password is wrong!`, `Your password is INVALID.`,
		`The password is incorrect!`, `The password is required!`, `See the --password documentation.`,
		`This is the --password documentation.`, `pw changeme!`, `pw ****!`, `pw ${DB_PASSWORD}!`,
		`--password-file /tmp/pw`, `-p 5432`, `이걸로 로그인해: hunter2`, `|KEY:sk-proj-xxxx|`,
		`pw |chestnut|!`, `pw |chestnut|:`, `pw |chestnut!|!`, `pw <your-password>!`,
		`비번은 changeme야!`, `pw 12개입니다`, `비번은 12 이상`, `pw 12문자`, `비번은 12글자부터`,
		`See --password syntax.`, `The --password switch takes input`, `--password accepts strings`,
		`--password |help| && next`, `--password |never|; echo ok`, `--password |help| > out`,
		`--password |help|>out`, `--password |never|<in`, "`mysql --password |never|`",
		`Via --password |Meadow9| for login`, `--password |Meadow9| for login`,
		`"--password |wrong|" here`, `--password |chestnut|.`, `--password |Reset!| --next`,
		"--password |help|\nnext line", `pw |a$bc92|!`, `pw |che|로`, `password is |chestnut| please`,
		`mysql --password |plumtree| app`, `mysql -u root --password |orchard| mydb`,
		`--password |q|`, `mysql --password=|plumtree| app`, `--password |apricot|`,
		`mysql --password=|Banana| --quiet`, `--password |apple,pie9|`, `--password |abc1,snow2|`,
		`mysql --password=|Reset!| -u user`, `mysql --password="|Reset!|" -u user`,
		`mysql --password=change -u user`, `mysql --password=an`, `mysql --password=|Change| -u user`,
		`--password Reset!`, `--password reset!`, `--passwd |Wrong|`, `--pass |Never4get|`,
		`--password documentation.`, `--password reset.`, `--password wrong?`,
		`--db-password=|Wrong-Horse|`, `--password=|to|`, `--password "|to|"`, `--password=|not|`,
		`--password |chestnut|`, `Authorization: Bearer |chestnut|`, `Authorization: Bearer |tree|`,
		`Authorization: Bearer |abc.def.ghi123|`, `Authorization: Bearer |opaque|`,
		`curl -H 'Authorization: Basic |YTpi==|'`, `Proxy-Authorization: Bearer change`, `--password |Tru|`,
		`DB_PASSWORD: "|jelly bean|" # note`, `DB_PASSWORD: |Blue| # comment`,
		`DB_PASSWORD: |Blue#2026|`, `DB_PASSWORD: |Blue#2026| # quoted?`, `DB_PASSWORD: |chestnut|`,
		`DB_PASSWORD=|Purple,Star9|`, `DB_PASSWORD=|Evening;Rain7|`, `DB_PASSWORD=|long plain phrase|`,
		`DB_PASSWORD=|Top]Span9|`, `DB_PASSWORD=|White}Star|`, `DB_PASSWORD=|Reset!|`, `PW=|abcd123|`,
		`DB_PASSWORD=|abc| # comment`, `DB_PASSWORD=|River9| # comment`, `DB_PASSWORD=|Leaf7| # comment $NAME`,
		`password = |request.form["password"]|`,
		`Example: https://user:|EMAIL:pass@example.org|/`, `postgres://user:|S3cr3t!|@host/@abc`,
		`postgres://user:|foo$val99|@host`, `postgres://user:|p%40ss%2Fword9|@db`,
		`postgres://user:|juniper|@host`, `scheme://user:|chestnut|@host`,
		`{"one":"postgres://a:|Saffron7|@db","two":"postgres://b:|Pebble4|@host"}`,
		`{"one":"postgres://a:|Saffron7|@db/x","two":"postgres://b:|Pebble4|@host/y"}`,
		`{"password":"|p@$w0rd|"}`, `{"password":"|a$bc92|"}`, `{"password":"|pa$sword7!|"}`,
		`{"password":"|spark$le9|"}`, `{"password":"ab\"cd"}`, `{"password":"a\u0062cd"}`,
		`{"password":"42"}`, `{"password": "|mango|"}`, `{"password": "|chestnut|"}`,
		`{"password":"|Hazel7Q|","n":1}`, `{"password":"|Cedar9R|"}`, `{"n":11,"password":"|Spruce8M|"}`,
		`{"password":"|Walnut3F|","ready":true}`, `{"password":"|a,b|","n":1.5e3}`,
		`{"n":2E-03,"password":"|Birch3S|","id":4111111111111111,"other":-0}`,
		`{"password":"|p@$w0rd|","n":1}`, `{"password":"|Cedar9R|","n":2}`,
		`{"password":"[42]","n":2}`, `{"n":1,"password":"fake\u0041Breeze"}`,
		`{"n":1,"password":"|foo$val99|"}`, `{"password":"1357","n":1}`, `{"password":"1234","n":42}`,
		`Authorization: Bearer |EMAIL:rose@example.org|`,
		`비번은 |walnut|`, `비밀번호: |spruce|`, `pw |fern|`, `pw |a1|`, `pw |Kiwi123|`,
		`비번은 "|two words|"`, `비밀번호: "|Red Bird 7|"`, `비밀번호: "|lower case|"`,
		`pw |walnut|`, `pw "|walnut|"`, `비밀번호: "|봄바람|"`, `비밀번호: |abc1|`,
		`비번은 |Tiger#2024|야`, `비밀번호: |Maple9|!`, `비밀번호: "|Maple9!|"`,
		`비번은 |chestnut|`, `비밀번호: |chestnut|`, `pw |chestnut|`,
		`비번은 |Tiger#2024| 기억해`, `비밀번호: 1357 알려주지 마`, `비밀번호: |Tiger#2024| 잊지 마세요`,
		`비번은 Reset! 써줘`, `비번은 reset 로 로그인해`, `비밀번호는 |Wrong-Horse| 입니다`,
		`비번은 1357로 로그인해`, `비번은 1234 글자 이상`, `pw: 1234 자리 이상`,
		`비번은 8 글자 이상`, `비번은 8비밀 기억해`, `패스워드는 |Never4get|입니다.`,
		`pw Reset!`, `pw |Wrong-Horse|`, `pw |Never4get|`, `pw "|wrong|"`,
		`The password is |Never4get| for now.`, `My password is |Wrong-Horse| today.`,
		`The password is Reset! for login.`, `The password is "|not|" today.`, `password is |chestnut|.`,
		`--password x`, "--password x\nAuthorization: Bearer x\n{\"password\":\"x\"}\nDB_PASSWORD: x\nDB_PASSWORD=x\nscheme://user:x@host\n비번은 x\n비밀번호: x\npw x",
		`if password == "":`, `--password ${{ secrets.X }}`, `--password "${{ secrets.X }}"`,
		"`--password` sets a value", `Use --password to authenticate.`, `Example: --password <your-password>`,
		`password: ${ENV}`, `https://host/path:a@b`, `user:pass@ in prose`, `sk-...xxx`,
		`--password ${DB_PASSWORD}`, `--password $PASSWORD`, `--password xxx`, `--password ****`,
		`--password changeme`, `password: must be 8+ chars`, `[[pw: hunter2]]`, `--password "${DB_PASSWORD}"`,
		`DB_PASSWORD: ${DB_PASSWORD}`, `--password <your-password>`, `password: ${DB_PASSWORD}`,
		`--password ${PASSWORD:-unset}`, `mysql --password "${{ secrets.X }}"`, `This is --password documentation.`,
		`ab"cd`, `abcd`, `request.form`, `${{ secrets.X }}`, `x`, `for`, `with`, `recovery`, `8~16자`, `missing`, `help`,
		"# Example\nUse --password for login.", `Use --password with caution.`, `hunter2`,
		`비밀번호는 다음 화면에서 바꿔요`, `비밀번호를 잊어버렸어요`, `비밀번호는 8자 이상이어야 해요`,
		`비번은 |바나나사과|`, `비밀번호: |봄바람|`, `pw 변경 방법`, `비밀번호는 8~16자 사이로 설정하세요`,
		`비번은 |한글뿐이다|`,
		`비밀번호는 8자 이상, 숫자 포함입니다.`, `비밀번호는 8글자`, `비번은 8자`,
		`password is wrong`, `password reset link`, `password is not valid.`, `Do not log this.`,
		`password is case sensitive.`, `upper case letters`, `pw recovery instructions`, `pw reset link`,
		`pw help page`, `password is too short`, `password is missing`, `password is case-sensitive`,
		`The password is not valid here.`, `This password is no longer valid.`, `password is never`,
		`Your password is also required.`, `password is still`, `password is now`, `password is invalid`,
		`The password is incorrect.`, `password is expired`, `password is too`, `password is required`,
		`The password is entirely optional.`, `The password is already set.`, `Send to John tomorrow.`,
		`DB_PASSWORD=****`, `pw changeme`, `pw <your-password>`, `DB_PASSWORD=$PASSWORD`, `pw ${DB_PASSWORD}`, `pw x`,
		`{"password":42}`, `{"password":4111111111111111,"n":1700000000123}`,
		`{"password":"<your-password>","n":1}`, `{"n":1,"password":"${DB_PASSWORD}"}`,
		`{"password":"|KEY:ghp_xxx|","n":1}`, `Example: --password |KEY:ghp_xxx|`, `--password |KEY:ghp_xxx|`,
		"Use `mysql --password |KEY:ghp_xxx|` as an example.", `mysql --password |KEY:ghp_xxx|`, `|KEY:ghp_xxx|`,
	} {
		text := strings.NewReplacer("|KEY:", "", "|EMAIL:", "", "|", "").Replace(marked)
		t.Run(text, func(t *testing.T) {
			found := contextual(text, detect.Options{})
			if text == key {
				require.Len(t, found, 1)
				require.Equal(t, detect.Key, found[0].Type)
				require.Equal(t, [2]int{0, len(key)}, [2]int{found[0].Start, found[0].End})
				return
			}
			var want, got []reviewHit
			pos := 0
			for i, part := range strings.Split(marked, "|") {
				if i%2 == 1 {
					kind := detect.Password
					if value, isKey := strings.CutPrefix(part, "KEY:"); isKey {
						part, kind = value, detect.Key
					} else if address, isEmail := strings.CutPrefix(part, "EMAIL:"); isEmail {
						part, kind = address, detect.Email
					} else {
						checkBarePassword(t, part)
					}
					want = append(want, reviewHit{kind, pos, pos + len(part), false})
				}
				pos += len(part)
			}
			for _, f := range found {
				switch f.Type {
				case detect.Password, detect.Key, detect.Email:
					got = append(got, reviewHit{f.Type, f.Start, f.End, f.Registered})
				case detect.Card:
					require.Equal(t, "4111111111111111", text[f.Start:f.End])
				case detect.Phone, detect.RRN, detect.Name:
					t.Fatalf("unexpected %s at %d:%d", f.Type, f.Start, f.End)
				}
			}
			require.Equal(t, want, got)
		})
	}
}

func checkBarePassword(t *testing.T, value string) {
	t.Helper()
	if value == "mango9 PGPASSWORD=berry9" {
		// The whole dotenv tail contains an independent marker on its own.
		require.Equal(t, []detect.Finding{{
			Type: detect.Password, Start: len("mango9 PGPASSWORD="), End: len(value),
		}}, contextual(value, detect.Options{}))
	} else {
		require.Empty(t, contextual(value, detect.Options{}), value)
	}
	opts := detect.Options{Registered: []detect.Registered{{Type: detect.Password, Normalized: value}}}
	require.Equal(t, []detect.Finding{{
		Type: detect.Password, End: len(value), Registered: true,
	}}, contextual(value, opts), value)
}
