package exitcheck_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

// Compose shell lines only in containers that can carry a script. Native
// YAML and JSON mappings below use their own field and neighbour syntax.
func TestCredentialPositionMatrix(t *testing.T) {
	t.Parallel()
	var cases []credentialCase
	for _, form := range []credentialCase{
		{"env", "API_KEY={value} client", token.KEY, nil},
		{"quoted", `PASSWORD="  {value} " client`, token.PW, nil},
		{"empty", `PASSWORD="" API_KEY={value} client`, token.KEY, nil},
		{"escaped", `PASSWORD=one\ {value} client`, token.PW, nil},
		{"equals", "client --token={value}", token.KEY, nil},
		{"separate", "client --password {value}", token.PW, nil},
		{"quotedFlag", `client --password " {value}"`, token.PW, nil},
		{"tab", "client --api-key\t{value}", token.KEY, nil},
		{"ordinaryEnv", "TOKEN=$TOKEN mkdir -p {value}", "", nil},
		{"ordinaryUser", `TOKEN="one two" client --user {value}`, "", nil},
		{"ordinaryArg", `TOKEN=a client API_KEY={value}`, "", nil},
		{"ordinaryQuoted", `client "note --password {value}"`, "", nil},
		{"ordinaryEscape", `PASSWORD=one\ two cp -p {value}`, "", nil},
		{"ordinaryEmpty", `PASSWORD="" client --user {value}`, "", nil},
	} {
		for _, n := range []fieldNeighbour{
			{"alone", "", ""},
			{"before", "MODE=local ", ""},
			{"after", "", " MODE=local"},
			{"command", "", " && mkdir -p xxx"},
			{"second", `TOKEN="safe" `, ""},
		} {
			line := n.before + form.text + n.after
			encoded, err := json.Marshal(line)
			require.NoError(t, err)
			for name, text := range map[string]string{
				"raw": line, "indent": "   " + line, "sequence": "steps:\n  - " + line,
				"command": `{"command":` + string(encoded) + `}`,
				"argv":    `{"cmd":["sh","-c",` + string(encoded) + `]}`,
			} {
				cases = append(cases, credentialCase{name + "/" + form.name + "/" + n.name, text, form.kind, nil})
			}
		}
	}
	for _, form := range []credentialCase{
		{"env", "API_KEY={value}", token.KEY, nil},
		{"quoted", `PASSWORD=" {value}"`, token.PW, nil},
		{"empty", `PASSWORD="" API_KEY={value}`, token.KEY, nil},
		{"ordinary", "TOKEN=$TOKEN MODE={value}", "", nil},
	} {
		for _, n := range []fieldNeighbour{
			{"alone", "", ""},
			{"before", "MODE=a ", ""},
			{"after", "", " MODE=a"},
			{"command", "", "; mkdir -p xxx"},
			{"second", "", " SECRET=safe"},
		} {
			text := "export " + n.before + form.text + n.after
			cases = append(cases, credentialCase{"export/" + form.name + "/" + n.name, text, form.kind, nil})
		}
	}
	runCases(t, append(cases, mappingCases()...))
}

type fieldNeighbour struct{ name, before, after string }

func TestOrdinaryCommandBoundaries(t *testing.T) {
	t.Parallel()
	runCases(t, []credentialCase{
		{"quotedMapping", `TOKEN=$TOKEN echo "password: {value}"`, "", nil},
		{"endOfOptions", `TOKEN=$TOKEN echo -- --password {value}`, "", nil},
		{"argvEnd", `["echo","--","--token","{value}"]`, "", nil},
		{"notScript", `["echo","-c","API_KEY={value} client"]`, "", nil},
		{"argumentBearer", `TOKEN=$TOKEN client --user Bearer {value}`, "", nil},
		{"emptyPrefix", `TOKEN= client API_KEY={value}`, "", nil},
		{"afterEscapedQuote", `MODE='a\' PASSWORD={value} client`, token.PW, nil},
	})
}

func mappingCases() []credentialCase {
	cases := []credentialCase{
		{"jsonCommand", `{"cmd":"API_KEY={value} client"}`, token.KEY, nil},
		{"jsonEscapes", `{"cmd":"API\u005fKEY=\u0022 {value}\" client"}`, token.KEY, nil},
		{"jsonNote", `{"note":"API_KEY={value} client"}`, "", nil},
		{"argvLiteral", `["echo","API_KEY={value} client"]`, "", nil},
		{"jsonNewline", `{"cmd":"echo ok\nAPI_KEY={value} client"}`, token.KEY, nil},
		{"yamlSibling", "accounts:\n  - password:\n    contact: {value}", "", nil},
		{"yamlNext", "accounts:\n  - password:\n  - name: {value}", "", nil},
	}
	cases = slices.Grow(cases, 5*4*3+5)
	for _, n := range []fieldNeighbour{
		{"alone", "", ""},
		{"before", "name: a\n", ""},
		{"after", "", "\nname: b"},
		{"command", "", "\nrun: mkdir -p xxx"},
		{"second", "token: demo\n", ""},
	} {
		for _, f := range []fieldNeighbour{
			{"inline", "password: ", ""},
			{"nested", "password:\n  ", "\n"},
			{"block", "password: |-\n  ", "\n"},
			{"yamlQuoted", "password: '", "'"},
		} {
			line := n.before + f.before + "{value}" + f.after + n.after
			for name, prefix := range map[string]string{"raw": "", "indent": "  ", "list": "accounts:\n  - "} {
				indent := strings.Repeat(" ", len(prefix)-strings.LastIndex(prefix, "\n")-1)
				text := prefix + strings.ReplaceAll(strings.TrimSuffix(line, "\n"), "\n", "\n"+indent) + "\n"
				cases = append(cases, credentialCase{name + "/" + f.name + "/" + n.name, text, token.PW, nil})
			}
		}
	}
	for _, n := range []fieldNeighbour{
		{"alone", "", ""},
		{"before", `"name":"a",`, ""},
		{"after", "", `,"name":"b"`},
		{"command", "", `,"command":"mkdir -p xxx"`},
		{"second", `"token":"demo",`, ""},
	} {
		text := "{" + n.before + `"password":"{value}"` + n.after + "}"
		cases = append(cases, credentialCase{"json/" + n.name, text, token.PW, nil})
	}
	return cases
}
