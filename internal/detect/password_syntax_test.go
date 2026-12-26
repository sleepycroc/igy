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
		`export API_KEY = ~KEY:Mango94~`, `export DB_PASSWORD = ~Fig92~`, `export API_KEY= ~KEY:Acorn98~`,
		`export API_KEY=~KEY:Birch71 amber berry~`, " \texport\tDB_PASSWORD \t= \t~Lake 94~ # note",
		`API_KEY=~KEY:Harbor&&Cliff57~`, `DB_PASSWORD=~Ivy44||Yew55~`, `PASSWORD="~-Tango93~"`,
		`API_KEY=~KEY:Mango99&&Plum82~`, `DB_PASSWORD=~Clove61&&Pear78~`, `API_KEY=~KEY:Opal88~#note`, `API_KEY=changeme#comment`,
		`API_KEY=~KEY:JR95 --lime88~`, `DB_PASSWORD=~amber twilight sky~`, `export API_KEY=~KEY:Plum82~; echo ok`,
		"API_KEY=~KEY:Harbor&&Cliff57~\nDB_PASSWORD=~Ivy44||Yew55~",
		`postgres://admin:changeme@db.site:123/app`, `curl -u admin:~Z~`, `<password>~Z~</password>`,
		`export DB_PASSWORD=~Leaf98~&&export API_KEY=~KEY:Fir88~`, `env DB_PASSWORD=~Rose78~&DB_PASSWORD=~Petal92~`,
		`DB_PASSWORD=~Secret96~ node server.js`, `DB_PASSWORD=~Birch987~ npm run start`, `DB_PASSWORD=~Hunter93~ python3 app.py`,
		`DB_PASSWORD=**** python app.py`, `DB_PASSWORD=xxx npm run start`, `env DB_PASSWORD=changeme node app.js`,
		`export DB_PASSWORD=~Bloom91~; DB_PASSWORD=~Blue92~ node server.js`,
		`DB_PASSWORD=~Rock17~ pnpm dev`, `DB_PASSWORD=~Wind18~ bun run`, `DB_PASSWORD=~Air19~ sh`,
		`API_KEY=~KEY:Zebra86~`, `export API_KEY=~KEY:Thyme88~ DB_PASSWORD=~Maple98~`,
		`export DB_PASSWORD=~Thyme88~ API_KEY=~KEY:Maple98~`, `mysql --password=~Apple78~ -h example -u root`,
		`curl -u admin:~Mint93~`, `<password>~Mint94~</password>`, `curl -u admin:***; echo ok`,
		`curl -u admin:'~Opal92~' https://server`, `curl -u admin:~Sky91~ https://server`,
		`curl --user "admin:~Sky Blue92~" https://server`, `curl -H "Authorization: Bearer ~Cloud93~" https://server`,
		`curl -u admin:~Tulip91~ https://server?password=~Apple94~`, `{"password":"~Orchid89~"}`,
		`{"password":"~[95317]~","n":95317}`, `{"password":"~[42]~","n":42}`,
		`DB_PASSWORD=~Amber;Pear~ # note`, `export DB_PASSWORD=~Ivy44||Yew55~ # note`, `export DB_PASSWORD='~-Tango94~'`,
		`export API_KEY=~KEY:Amber98~&&DB_PASSWORD=~Cloud86~ ./job`, `export DB_PASSWORD=~Juniper97~&&API_KEY=~KEY:Jasmine98~`,
		`export DB_PASSWORD=~Amber77~&&DB_PASSWORD=~Maple99~`, `export API_KEY=~KEY:Amber98~&DB_PASSWORD=~Cloud86~`,
		`DB_PASSWORD=~Fir42~;echo ok`, `DB_PASSWORD=~Fir42~; echo ok`, `DB_PASSWORD=xxx;echo ok`,
		`DB_PASSWORD=~Thyme83~ node app.js`, `DB_PASSWORD=~Petal92~ npm start`, `DB_PASSWORD=~Maple99~ python3 manage.py migrate`,
		`DB_PASSWORD=changeme node app.js`, `DB_PASSWORD=~Palm17~ ./job`, `DB_PASSWORD=~Ash17~ /bin/tool`,
		`?password=~Mint91~`, `/login?password=~Mint92~`, `https://dev.local/login?password=~Mint93~`,
		`?user=bob&password=~Mint94~&x=1`, `../login?password=~Mint95~#fragment`, `?password=x`,
		`curl -u admin:"~Sky Blue92~" https://server`, `curl -u admin:'~Red Blue91~' https://server`,
		`curl -uadmin:~Oak922~ https://server`, `curl --user=admin:"~Sky Blue93~"`, `curl -uadmin https://server`,
		`curl -u admin:x`, `<password>x</password>`, `https://db.host?password=x`,
		"db:\n  password:\n    ~Jade67~", "db:\n  password: |-\n    ~First93\n    Second94~",
		"db:\n  password: |-\n    ~First93\n    Second94~\n  host: db", "password:\n  '~Jade 67~'\nnext: other",
		"db:\n  password:\n  host: untouched", "password:\n  child: untouched", `password: '~Moss''Leaf71~'`,
		`{"pass\u0077ord":"~Lavender77~","n":3}`, `{"\u0070ass\u0077ord":"~Lilac78~"}`, `{"pass\u0077ord":123}`,
		`const credentials = {"password": '~Sage88~'};`, `db: {"password": ~Redwood94~}`,
		`db: {"password": ~Redwood94~, "user": a}`, `{"password":-1.23e+4}`, `{"password":{"k":"v"}}`,
		`{"password":"~Pine\u0041Breeze~","n":2}`, `{"password":"~Pine\u0041Breeze~"}`,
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
