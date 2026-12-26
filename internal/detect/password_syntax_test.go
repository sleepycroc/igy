package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

// Tildes delimit exact PW spans. KEY: and EMAIL: identify other independent
// findings, including when the password comes second.
func TestPasswordSyntax(t *testing.T) {
	t.Parallel()
	const pat = "ghp_Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7xXx"
	for _, marked := range []string{
		`DB_PASSWORD=~Birch81~ psql`, `DB_PASSWORD=~Maple82~ docker compose up`,
		`env DB_PASSWORD=~Oak83~; echo ok`, `docker run -e DB_PASSWORD=~Cedar84~&& echo ok`,
		`{"stdout":"[INFO] PASSWORD=\"~Maple85~\"\nPASSWORD=\"~Oak86~\""}`,
		`API_KEY=~KEY:Jet91~ DB_PASSWORD=~Acorn92~ psql`, `DB_PASSWORD=~Acorn93~ && echo ok`,
		`DB_PASSWORD=xxx psql`, `DB_PASSWORD=changeme psql`, `DB_PASSWORD=<your-password> psql`,
		`curl -H'Authorization: Bearer ~Snow79~' https://localhost`,
		`docker run -e DB_PASSWORD=~Blue84~; echo done`, `mysql --password=~Oak85~ --user sample`,
		`DB_PASSWORD='~Pear86~' API_KEY=~KEY:Lake87~`, `docker run -e DB_PASSWORD=xxx; echo ok`,
		`{"password":"~Citrus89~","n":1}`, `pw는 "~two words~"야`,
		`env DB_PASSWORD=****&& echo ok`, `env DB_PASSWORD=~Birch96~ app; echo ok`, `export DB_PASSWORD=~Shell98~; echo done`,
		`docker run -e DB_PASSWORD=~Grove91~ --env API_KEY=~KEY:River92~ app`, `pw는 ~Olive93~야`,
		`{"password":"~Pine94~","password2":"Pine95"}`, `mysql --password=~Birch96~ -h example.org`, `비밀번호는 8자여야 합니다.`,
		`DB_PASSWORD=~Ridge95~ docker compose up && echo ok`, `env DB_PASSWORD=~Bus96~ psql`,
		`{"password":"~pale blue sky~"}`, `--password=~#Pond878~ --user bob`, `mysql --password=~Flora97~ --user demo`,
		`API_KEY=~KEY:BlueKey93~`, `export DB_PASSWORD=~Acorn89~ API_KEY=~KEY:` + pat + `~`,
		`{"stdout":"[INFO] PASSWORD=\"~Owl96~\"\nAPI_KEY=\"~KEY:` + pat + `~\""}`,
		`API_KEY_FILE=~KEY:/tmp/fixture~`, `API_KEY=foo`, `PASSWORD_FILE=Birch98`, `DB_PASSWORD_FILE=/tmp/test`,
		`env DB_PASSWORD=~Pear99~ echo ~EMAIL:user@example.org~`, `DB_PASSWORD=~Fig91~ docker compose up && echo ~EMAIL:user@example.org~`,
		`API_KEY="~KEY:Open91~" DB_PASSWORD=~Olive92~ client`, `API_KEY=~KEY:Maple9~`,
		`docker run -e DB_PASSWORD=~Juicy8~ image`, `env DB_PASSWORD=~Plum94~; echo ~KEY:` + pat + `~`,
		`export DB_PASSWORD=~Red91~||echo done`, `export DB_PASSWORD=~Red92~>out`, `env DB_PASSWORD=~Red93~<in`,
		`env DB_PASSWORD=~Red94~&next`, `env DB_PASSWORD=~Red95~|cat`, `env DB_PASSWORD="~Red;96~" next`,
		`export DB_PASSWORD=~#Rose77~; echo ok`, `mysql --password=~Rose78~ example`,
		`Run mysql --password=~Rose78~ -h example now.`, `For example: mysql --password=Rose78`,
		`export DB_PASSWORD=~Topo111~; echo ok`, `env DB_PASSWORD=~Plum97~; echo ok`,
		`export DB_PASSWORD=xxx; echo ok`, `export DB_PASSWORD=****; echo ok`,
		`export DB_PASSWORD=${VAR}; echo ok`, `export DB_PASSWORD=$VAR; echo ok`,
		`export DB_PASSWORD=${VAR:-x}; echo ok`, `export DB_PASSWORD=${{ secrets.X }}; echo ok`,
		`docker run -e DB_PASSWORD=~Flame22~;echo done`, `docker run -e DB_PASSWORD=xxx;echo done`,
		`docker run -e DB_PASSWORD=changeme; echo done`, `export DB_PASSWORD=~Acorn89~ API_KEY=~KEY:Jet90~`,
		`API_KEY=~KEY:Thyme7798Q~`, `MODE=dev client DB_PASSWORD=~Pear20~`,
		`DB_PASSWORD=~Birch97~ docker compose up && echo done`,
		`export DB_PASSWORD=changeme; echo ok`, `export DB_PASSWORD=xxx&& next`, `env PASSWORD=****|cat`,
		`export DB_PASSWORD=~Frost88~ API_KEY=~KEY:Thyme7798Q~`,
		`export API_KEY=~KEY:Lake99~ DB_PASSWORD=~Stone99~`,
		`export API_KEY="~KEY:Oak 10~" DB_PASSWORD='~Top; 11~'`,
		`{"stdout":"[INFO] PASSWORD=\"~Star90~\"\nDB_PASSWORD=\"~Pear91~\""}`,
		`{"stdout":"PASSWORD=\"~Birch87~\""}`, `{"stdout":"[INFO] DB_PASSWORD=~Gull88~"}`,
		`{"stdout":"[INFO] DB_PASSWORD=~Fir88~\nAPI_KEY=~KEY:Kite99~"}`,
		`{"stdout":"DB_PASSWORD=~Gull88~","code":0}`, `{"stdout":"[INFO] DB_PASSWORD=~Gull88~","code":0}`,
		`{"stdout":"DB_PASSWORD=~Gull88~\nPASSWORD=~Pine87~","other":"ok"}`,
		`{"stdout":"[INFO] PASSWORD=\"~Star90~\"\nAPI_KEY=\"~KEY:Lake99~\""}`,
		`mysql --password=~#Rose77~ -u root`, `mysql --password=~Rose78~ -h example -u root`,
		`mysql --password=~Rose78~ --user sample`, `--password # missing`, `e.g. --password=hunter2`,
		"mysql --password='~Rose`75~' -u root", "pw `~Hazel81~`", "비번은 `~Peach80~`야",
		"pw `changeme`", "pw `${PASSWORD}`", "Run `mysql --password=~Pear81~` now.",
		`"password": ~Lilac71~`, "config:\n  \"password\": ~Lilac71~",
		"{\"password\"\n: \"~Lilac73~\"}", "db:\n  password: |-\n    ~Lilac72~",
		"db:\n  password: ~pale blue sky~", `password: must be 8+ chars`,
		"{\"password\"\n: 42}", `{"password":"~[95317]~"}`, `{"password":"~[95317]~","n":2}`,
		`{"password":"~Alpine11~","n":2}`, `{"password":"~Cove77~","count":100}`,
		`{"password":"${{ secrets.DB }}","n":2}`, `{"password":"${VAR:-x}"}`,
		`Authorization: Bearer ~Sea91~`, `Authorization: Bearer -Ab9Y2`,
		`{"password":"-Lilac74"}`, `mysql --password='-Rose76' -u root`,
		`postgres://user:~Gold82~@host1/x,postgres://user:~Gray83~@host2/y`,
		`postgres://user:~Gold82~@db.test,postgres://user:~Gray83~@db.test`,
		`curl -u admin:~Fir24~ https://api.internal/x`, `curl --user admin:~Oak:123~`, `curl -u :~Maple44~`,
		`curl --user="me:~red bird~"`, `curl -u admin`, `curl --user admin:`, `curl -u user:$PASSWORD`,
		`<password>~Fir30~</password>`, `<DB_PASSWORD>~blue sky~</DB_PASSWORD>`, `<password>changeme</password>`,
		`<password>not a pair</passwd>`, `<password-file>path</password-file>`,
		`https://api.internal/login?user=bob&password=~Fir31~&x=1`,
		`https://api.internal/?password=~red%26blue~&passwd=~pink~#part`,
		`https://api.internal/?p%61ssword=~p%40ss~`, `https://api.internal/?password=%24PASSWORD`,
		`https://api.internal/?password=${PASSWORD}&x=1`, `https://host/path#?password=ignored`,
		`DB_PASSWORD=~Fir21~ DB_USER=bob node app.js`, `env DB_PASSWORD=~Fir22~ node app.js`,
		`mysql --password="~Fir 23~" -u root`, `git clone https://bob:~Fir25~@github.com/org/repo.git`,
		`PASSWORD: '~Fir27~' # note`, `password = "~Fir28~"`, `password = ~Fir29~`,
		`{"auth":{"password":"~Fir32~","user":"a"}}`, "--password\t~Fir33~", `mysql --password ~Fir34~;echo done`,
		`docker run --env DB_PASSWORD=~Fir35~ --env API_KEY=~KEY:sk-abc~ app`,
		`[{"password":"~Fir36~"},{"password":"~Fir37~"}]`, `password: ~Fir38~   # trailing comment`,
		`- password: ~Fir39~`, `DB_PASSWORD="~Fir40~" DB_HOST=db`, `echo "DB_PASSWORD=~Fir41~" >> .env`,
		`psql "postgresql://u:~Fir42~@h:5432/d?sslmode=require"`,
	} {
		t.Run(marked, func(t *testing.T) {
			var text strings.Builder
			want := make([]reviewHit, 0)
			for i, part := range strings.Split(marked, "~") {
				if i%2 == 0 {
					text.WriteString(part)
					continue
				}
				value, kind := part, detect.Password
				if key, ok := strings.CutPrefix(part, "KEY:"); ok {
					value = key
					kind = detect.Key
				} else if email, emailOK := strings.CutPrefix(part, "EMAIL:"); emailOK {
					value, kind = email, detect.Email
				}
				want = append(want, reviewHit{kind, text.Len(), text.Len() + len(value), false})
				text.WriteString(value)
			}
			found := detect.Detect(text.String(), detect.Options{})
			got := make([]reviewHit, 0, len(found))
			for _, f := range found {
				got = append(got, reviewHit{f.Type, f.Start, f.End, f.Registered})
			}
			require.Equal(t, want, got)
		})
	}
}
