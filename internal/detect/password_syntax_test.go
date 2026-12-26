package detect_test

import (
	"cmp"
	"slices"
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
		`API_KEY=~KEY:Brick7>Oak93~`, `DB_PASSWORD=~Peach7<Elm24~`, `API_KEY=~KEY:Oak11&code=Ash22~`,
		`DB_PASSWORD=~Brave92 go home~`, `DB_PASSWORD=~-Tango93~`, `SECRET_BYPASS=~KEY:Willow76~`,
		`TOKEN_PASS=~KEY:Atlas99~`, `API_KEY_PW=~KEY:Spruce93~`, `DB_PASSWORD=~secret~`, `API_KEY=~KEY:sample~`,
		`DB_PASSWORD_FILE=~Birch77~`, `SECRET_PASSWORD_FILE=~Tea77~`, `DB_PASSWORD=~Cedar88~#comment`,
		`DB_PASSWORD=~Alpha77~# prod`, `DB_PASSWORD=xxx#comment`, `API_KEY=~KEY:` + pat + `~`,
		`mysql --password ~Reset!~`, `mysql --password ~Lemon85!~`, `mysql --password ~Lemon85.~`,
		`client --password ~Mango81.~`, `sudo mysql --password ~Reset!~`, `acme --password ~Lemon85!~`,
		`mysql --db-password=~-Lark45~`, `client --password=~-Elm72~`, `mysql --db-password ~Bay39~`,
		`mysql --password='~Rock93~' -u admin`, `mysql --password=~Green94~ --db-password ~Amber95~`,
		`Authorization: Bearer ~-tK940c~`, `curl -H "Authorization: Bearer ~-6uWNxm3~" https://svc`,
		`{"password":"~-Rose77~","n":42}`, `password: ~-Moon75~`, `password: "~-Test91~"`, `DB_PASSWORD="~-Test91~"`,
		`postgres://dev:~-Violet73~@db:5432/test`, `postgres://user:~Lake97~@host:5432/path`,
		`API_KEY=~KEY:Stone57;Branch88 Leaf~`, `API_KEY=~KEY:Forest84 / Maple~`, `API_KEY=~KEY:Rose93|Grape72~`,
		`API_KEY=~KEY:Violet88~#comment`, `PASSWORD=~blueberry~`, `DB_PASSWORD=changeme#comment`,
		`DB_PASSWORD=~Apple72 dotnet run~`, `DB_PASSWORD=~Pear73;whoami~`, `DB_PASSWORD=~Amber74~`,
		`API_KEY=~KEY:Stone72~`, `API_KEY=~KEY:Obsidian38~`, `API_KEY=~KEY:abc-123-xxx~`,
		`DB_PASSWORD=~-Orange73~`, `API_KEY=~KEY:Root83+Plum42~`, `API_KEY=~KEY:Rain&Sun89~`,
		`DB_PASSWORD=~KEY:` + pat + `~`, `~KEY:ghp_Qwer753951xxx~`,
		`pw ~Plum86~야`, `비번은 ~Hazelnut71~이야`, `비번은 ~Peach72~입니다`, `비번은 ~Juniper91~이야!`,
		`비번은 ~복숭아87~이야`, `비밀번호: ~Lemur37~입니다`, `비번은 ~Mango37~예요`,
		`비번은 xxx예요`, `비번은 changeme이에요`, `비번은 ${VAR}예요`, `pw ${VAR}입니다`,
		`{"a":[{"password":"~Fjord33~"},{"password":"~Lake73~","n":42}]}`,
		`{"pass\u0077ord":"~Rosa83~","n":3}`, `{"password":"~9876~","n":9877}`,
		`{"password":"xxx","n":7}`, `{"password":"${VAR}","n":42}`,
		`pw ~Cedar74~야`, `pw ~Elm27~입니다`, `비번은 ~Birch42~이에요`, `비밀번호: ~Crane74~예요`,
		`비번은 ~Cedar83~이고 아이디는 admin`, `pw xxx입니다`, `pw changeme입니다`, `pw ****야`,
		`비번은 <your-password>예요`, `비번은 $VAR예요`, `pw: ${PASSWORD}야`,
		`{"password":"~-Tango94~"}`, `Authorization: Bearer ~-Tango95~`, `mysql --password=~-Tango96~ -u root`,
		`password: ~-Tango97~`, `postgres://u:~-Tango98~@h/db`, `mysql --password "~-Lime79~"`,
		`비밀번호: ~-Cloud93~`, `--password -v`, `mysql --password --verbose`,
		`export API_KEY = ~KEY:Mango94~`, `export DB_PASSWORD = ~Fig92~`, `export API_KEY= ~KEY:Acorn98~`,
		`export API_KEY=~KEY:Birch71 amber berry~`, " \texport\tDB_PASSWORD \t= \t~Lake 94~ # note",
		`API_KEY=~KEY:Harbor&&Cliff57~`, `DB_PASSWORD=~Ivy44||Yew55~`, `PASSWORD="~-Tango93~"`,
		`API_KEY=~KEY:Mango99&&Plum82~`, `DB_PASSWORD=~Clove61&&Pear78~`, `API_KEY=~KEY:Opal88~#note`, `API_KEY=changeme#comment`,
		`API_KEY=~KEY:JR95 --lime88~`, `DB_PASSWORD=~amber twilight sky~`, `export API_KEY=~KEY:Plum82; echo ok~`,
		"API_KEY=~KEY:Harbor&&Cliff57~\nDB_PASSWORD=~Ivy44||Yew55~",
		`postgres://admin:~EMAIL:changeme@db.site~:123/app`, `curl -u admin:~Z~`, `<password>~Z~</password>`,
		`https://user:~EMAIL:hunter2@db.example.org~/path`,
		`export DB_PASSWORD=~Leaf98&&export API_KEY=Fir88~`, `env DB_PASSWORD=~Rose78~&DB_PASSWORD=~Petal92~`,
		`DB_PASSWORD=~Secret96 node server.js~`, `DB_PASSWORD=~Birch987 npm run start~`, `DB_PASSWORD=~Hunter93 python3 app.py~`,
		`DB_PASSWORD=~**** python app.py~`, `DB_PASSWORD=~xxx npm run start~`, `env DB_PASSWORD=changeme node app.js`,
		`export DB_PASSWORD=~Bloom91; DB_PASSWORD=Blue92 node server.js~`,
		`DB_PASSWORD=~Rock17 pnpm dev~`, `DB_PASSWORD=~Wind18 bun run~`, `DB_PASSWORD=~Air19 sh~`,
		`API_KEY=~KEY:Zebra86~`, `export API_KEY=~KEY:Thyme88 DB_PASSWORD=Maple98~`,
		`export DB_PASSWORD=~Thyme88 API_KEY=Maple98~`, `mysql --password=~Apple78~ -h example -u root`,
		`curl -u admin:~Mint93~`, `<password>~Mint94~</password>`, `curl -u admin:***; echo ok`,
		`curl -u admin:'~Opal92~' https://server`, `curl -u admin:~Sky91~ https://server`,
		`curl --user "admin:~Sky Blue92~" https://server`, `curl -H "Authorization: Bearer ~Cloud93~" https://server`,
		`curl -u admin:~Tulip91~ https://server?password=~Apple94~`, `{"password":"~Orchid89~"}`,
		`{"password":"~[95317]~","n":95317}`, `{"password":"~[42]~","n":42}`,
		`DB_PASSWORD=~Amber;Pear~ # note`, `export DB_PASSWORD=~Ivy44||Yew55~ # note`, `export DB_PASSWORD='~-Tango94~'`,
		`export API_KEY=~KEY:Amber98&&DB_PASSWORD=Cloud86 ./job~`, `export DB_PASSWORD=~Juniper97&&API_KEY=Jasmine98~`,
		`export DB_PASSWORD=~Amber77&&DB_PASSWORD=Maple99~`, `export API_KEY=~KEY:Amber98&DB_PASSWORD=Cloud86~`,
		`DB_PASSWORD=~Fir42;echo ok~`, `DB_PASSWORD=~Fir42; echo ok~`, `DB_PASSWORD=~xxx;echo ok~`,
		`DB_PASSWORD=~Thyme83 node app.js~`, `DB_PASSWORD=~Petal92 npm start~`, `DB_PASSWORD=~Maple99 python3 manage.py migrate~`,
		`DB_PASSWORD=~changeme node app.js~`, `DB_PASSWORD=~Palm17 ./job~`, `DB_PASSWORD=~Ash17 /bin/tool~`,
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
		`DB_PASSWORD=~Birch81 psql~`, `DB_PASSWORD=~Maple82 docker compose up~`,
		`env DB_PASSWORD=~Oak83~; echo ok`, `docker run -e DB_PASSWORD=~Cedar84~&& echo ok`,
		`{"stdout":"[INFO] PASSWORD=\"~Maple85~\"\nPASSWORD=\"~Oak86~\""}`,
		`API_KEY=~KEY:Jet91 DB_PASSWORD=Acorn92 psql~`, `DB_PASSWORD=~Acorn93 && echo ok~`,
		`DB_PASSWORD=~xxx psql~`, `DB_PASSWORD=~changeme psql~`, `DB_PASSWORD=~<your-password> psql~`,
		`curl -H'Authorization: Bearer ~Snow79~' https://localhost`,
		`docker run -e DB_PASSWORD=~Blue84~; echo done`, `mysql --password=~Oak85~ --user sample`,
		`DB_PASSWORD='~Pear86~' API_KEY=~KEY:Lake87~`, `docker run -e DB_PASSWORD=xxx; echo ok`,
		`{"password":"~Citrus89~","n":1}`, `pw는 "~two words~"야`,
		`env DB_PASSWORD=****&& echo ok`, `env DB_PASSWORD=~Birch96~ app; echo ok`, `export DB_PASSWORD=~Shell98; echo done~`,
		`docker run -e DB_PASSWORD=~Grove91~ --env API_KEY=~KEY:River92~ app`, `pw는 ~Olive93~야`,
		`{"password":"~Pine94~","password2":"Pine95"}`, `mysql --password=~Birch96~ -h example.org`, `비밀번호는 8자여야 합니다.`,
		`DB_PASSWORD=~Ridge95 docker compose up && echo ok~`, `env DB_PASSWORD=~Bus96~ psql`,
		`{"password":"~pale blue sky~"}`, `--password=~#Pond878~ --user bob`, `mysql --password=~Flora97~ --user demo`,
		`API_KEY=~KEY:BlueKey93~`, `export DB_PASSWORD=Acorn89 API_KEY=~KEY:` + pat + `~`,
		`{"stdout":"[INFO] PASSWORD=\"~Owl96~\"\nAPI_KEY=\"~KEY:` + pat + `~\""}`,
		`API_KEY_FILE=~KEY:/tmp/fixture~`, `API_KEY=~KEY:foo~`, `PASSWORD_FILE=~Birch98~`, `DB_PASSWORD_FILE=~/tmp/test~`,
		`env DB_PASSWORD=~Pear99~ echo ~EMAIL:user@example.org~`, `DB_PASSWORD=Fig91 docker compose up && echo ~EMAIL:user@example.org~`,
		`API_KEY="~KEY:Open91~" DB_PASSWORD=~Olive92~ client`, `API_KEY=~KEY:Maple9~`,
		`docker run -e DB_PASSWORD=~Juicy8~ image`, `env DB_PASSWORD=~Plum94~; echo ~KEY:` + pat + `~`,
		`export DB_PASSWORD=~Red91||echo done~`, `export DB_PASSWORD=~Red92>out~`, `env DB_PASSWORD=~Red93~<in`,
		`env DB_PASSWORD=~Red94~&next`, `env DB_PASSWORD=~Red95~|cat`, `env DB_PASSWORD="~Red;96~" next`,
		`export DB_PASSWORD=#Rose77; echo ok`, `mysql --password=~Rose78~ example`,
		`Run mysql --password=~Rose78~ -h example now.`, `For example: mysql --password=Rose78`,
		`export DB_PASSWORD=~Topo111; echo ok~`, `env DB_PASSWORD=~Plum97~; echo ok`,
		`export DB_PASSWORD=~xxx; echo ok~`, `export DB_PASSWORD=~****; echo ok~`,
		`export DB_PASSWORD=${VAR}; echo ok`, `export DB_PASSWORD=$VAR; echo ok`,
		`export DB_PASSWORD=~${VAR:-x}; echo ok~`, `export DB_PASSWORD=~${{ secrets.X }}; echo ok~`,
		`docker run -e DB_PASSWORD=~Flame22~;echo done`, `docker run -e DB_PASSWORD=xxx;echo done`,
		`docker run -e DB_PASSWORD=changeme; echo done`, `export DB_PASSWORD=~Acorn89 API_KEY=Jet90~`,
		`API_KEY=~KEY:Thyme7798Q~`, `MODE=dev client DB_PASSWORD=~Pear20~`,
		`DB_PASSWORD=~Birch97 docker compose up && echo done~`,
		`export DB_PASSWORD=~changeme; echo ok~`, `export DB_PASSWORD=~xxx&& next~`, `env PASSWORD=****|cat`,
		`export DB_PASSWORD=~Frost88 API_KEY=Thyme7798Q~`,
		`export API_KEY=~KEY:Lake99 DB_PASSWORD=Stone99~`,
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
		`Authorization: Bearer ~Sea91~`, `Authorization: Bearer ~-Ab9Y2~`,
		`{"password":"~-Lilac74~"}`, `mysql --password='~-Rose76~' -u root`,
		`postgres://user:~Gold82~@host1/x,postgres://user:~Gray83~@host2/y`,
		`postgres://user:~EMAIL:Gold82@db.test~,postgres://user:~EMAIL:Gray83@db.test~`,
		`curl -u admin:~Fir24~ https://api.internal/x`, `curl --user admin:~Oak:123~`, `curl -u :~Maple44~`,
		`curl --user="me:~red bird~"`, `curl -u admin`, `curl --user admin:`, `curl -u user:$PASSWORD`,
		`<password>~Fir30~</password>`, `<DB_PASSWORD>~blue sky~</DB_PASSWORD>`, `<password>changeme</password>`,
		`<password>not a pair</passwd>`, `<password-file>path</password-file>`,
		`https://api.internal/login?user=bob&password=~Fir31~&x=1`,
		`https://api.internal/?password=~red%26blue~&passwd=~pink~#part`,
		`https://api.internal/?p%61ssword=~p%40ss~`, `https://api.internal/?password=%24PASSWORD`,
		`https://api.internal/?password=${PASSWORD}&x=1`, `https://host/path#?password=ignored`,
		`DB_PASSWORD=~Fir21 DB_USER=bob node app.js~`, `env DB_PASSWORD=~Fir22~ node app.js`,
		`mysql --password="~Fir 23~" -u root`, `git clone https://bob:~EMAIL:Fir25@github.com~/org/repo.git`,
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
			// This table asserts resolved findings. Keep all baseline
			// candidates as blockers, even the ones that lose resolution.
			input := text.String()
			opts := detect.Options{}
			base := detect.Candidates(input, opts)
			all := detect.AddContext(input, base, detect.ContextCandidates(input, opts))
			found := append(detect.Detect(input, opts), all[len(base):]...)
			slices.SortFunc(found, func(a, b detect.Finding) int { return cmp.Compare(a.Start, b.Start) })
			got := make([]reviewHit, 0, len(found))
			for _, f := range found {
				got = append(got, reviewHit{f.Type, f.Start, f.End, f.Registered})
			}
			require.Equal(t, want, got)
		})
	}
}
