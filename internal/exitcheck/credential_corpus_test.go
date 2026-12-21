package exitcheck_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

type credentialCase struct {
	name, text string
	kind       token.Type
	reasons    []exitcheck.Reason
}

// TestCredentialPositionCorpus is the shared gate for reviews 1–7. A field
// exercises both a personal handle and a filler at the same byte offset.
// Literal cases exercise ordered refusals and references without substitution.
func TestCredentialPositionCorpus(t *testing.T) {
	t.Parallel()
	runCases(t, corpus(t))
}

func corpus(t *testing.T) []credentialCase {
	t.Helper()
	email := handle(t, token.EMAIL, "")
	wire := token.Format(email)
	live := handle(t, token.KEY, "github")
	dead := handle(t, token.PW, "old")
	const (
		pw   = token.PW
		key  = token.KEY
		fill = exitcheck.Placeholder
		typo = exitcheck.NearMiss
	)
	cases := []credentialCase{
		{"envPassword", "PASSWORD={value}", pw, nil},
		{"envKey", "API_KEY={value}", key, nil},
		{"envProvider", "GITHUB_TOKEN={value}", key, nil},
		{"envQualified", "DB_PASSWORD_PROD={value}", pw, nil},
		{"envPasswd", "DB_PASSWD_TEST={value}", pw, nil},
		{"envPW", "PW_TEST={value}", pw, nil},
		{"envQuoted", `OPENAI_API_KEY_TEST="{value}"`, key, nil},
		{"emptyPassword", "PASSWORD=\nAPI_KEY={value}", key, nil},
		{"emptyKey", "API_KEY=\nPASSWORD={value}", pw, nil},
		{"CRLF", "PASSWORD=\r\nSECRET=  \r\nAPI_KEY={value}", key, nil},
		{"reverseCRLF", "PASSWORD= \r\nAPI_KEY=\r\nPASSWORD={value}", pw, nil},
		{"utf8Offset", "앞 PASSWORD=  \r\nTOKEN=\r\n\tAPI_KEY={value}", key, nil},
		{"envExport", "\nexport PASSWORD={value} # account\n", pw, nil},
		{"envBareKey", "KEY={value}", key, nil},
		{"envExportKey", "export KEY={value}", key, nil},
		{"envBlank", "PASSWORD=\n\n  {value}", pw, nil},
		{"envComment", "PASSWORD= # empty\n  {value}", pw, nil},
		{"envNext", "API_KEY=\r\n# PASSWORD=unused\r\n\r\nexport SECRET={value}", key, nil},
		{"envCommentOnly", "  # export API_KEY={value}", key, nil},
		{"envTrailingComment", "PASSWORD=foo # API_KEY={value}", pw, nil},
		{"envQuotedHash", "export PASSWORD='foo # {value}' # after", pw, nil},
		{"envQuotedBlank", "export API_KEY=\"\r\n\r\n  {value}\"", key, nil},
		{"envQuoteEnded", "PASSWORD=\"\n  foo\"\n  {value}", pw, nil},
		{"yamlFlat", "api_key: '{value}'", key, nil},
		{"yamlPlain", "api_key: {value}", key, nil},
		{"yamlInline", "account:\n  password: '{value}'\n", pw, nil},
		{"yamlNext", "secret:\r\n  token:\r\n    api_key: {value}\r\n", key, nil},
		{"yamlPasswordChild", "token:\n  password: {value}", pw, nil},
		{"yamlKeyChild", "secret:\n  api_key: {value}", key, nil},
		{"quotedYaml", "'password':\n  {value}\n", pw, nil},
		{"yamlLF", "password:\n  {value}\n", pw, nil},
		{"yamlCRLF", "api_key:\r\n  \"{value}\"\r\n", key, nil},
		{"yamlNested", "account:\n  password:\n    '{value}'\n", pw, nil},
		{"yamlBlank", "password:\n\n  {value}\n", pw, nil},
		{"yamlWhitespace", "account:\r\n  api_key:\r\n    \r\n    \"{value}\"\r\n", key, nil},
		{"yamlComment", "password: # personal account\n  {value}\n", pw, nil},
		{"yamlCommentOnly", "password:\n# pending\n  # note\n\n  {value} # done", pw, nil},
		{"yamlCommentSibling", "account:\n  password: # empty\n\n  contact: {value}", pw, nil},
		{"yamlNextField", "password: # empty\n\napi_key: {value}", key, nil},
		{"yamlCommentKey", "password:\n  # api_key: {value}\n  next", pw, nil},
		{"yamlBlockLiteral", "password: |\n\n  {value}\n", pw, nil},
		{"yamlBlockFold", "api_key: >\r\n  first\r\n\r\n  {value}\r\n", key, nil},
		{"yamlBlockStrip", "  password: |- # strip\n    first\n    {value}\n", pw, nil},
		{"yamlBlockKeep", "  token: >+\n    # note\n    {value}", key, nil},
		{"yamlBlockSibling", "account:\n  password: |+\n    first\n\n  contact: {value}", pw, nil},
		{"yamlBlockDedent", "api_key: >-\n  first\n{value}", key, nil},
		{"yamlQuoteEscaped", "password: \"before \\\" #\n  {value}\" # end", pw, nil},
		{"yamlQuotedBlank", "'password':\n\n  '{value}'\n", pw, nil},
		{"yamlNestedOpen", "account:\n  password:\n    '\n     {value}'\n", pw, nil},
		{"yamlDeep", "parent:\n  child:\n    password:\n     {value}\n", pw, nil},
		{"jsonFlat", `{"password": "{value}"}`, pw, nil},
		{"jsonCompact", `{"password":"{value}"}`, pw, nil},
		{"json", `{"secret": {"password":"{value}"}}`, pw, nil},
		{"multiJSON", "{\"secret\":\r\n  {\"api_key\"\n   :\r\n    \"{value}\"}}", key, nil},
		{"jsonLF", "{\"password\":\n  \"{value}\"}", pw, nil},
		{"jsonBlank", "{\"secret\" :\n\n  \"{value}\"}", key, nil},
		{"jsonWhitespace", "{\r\n \"api_key\"\r\n \r\n :\r\n \t\r\n \"{value}\"\r\n}", key, nil},
		{"jsonHash", `{"password":"text # {value}"}`, pw, nil},
		{"jsonHashBeforeKey", `{"note":"# not a comment","password":"{value}"}`, pw, nil},
		{"jsonHashNotKey", `{"note":"# password: {value}"}`, pw, nil},
		{"jsonAfterCredential", `{"secret":"a # b","contact":"{value}"}`, key, nil},
		{"jsonNullSibling", `{"secret":null,"contact":"{value}"}`, key, nil},
		{"jsonNumberSibling", `{"token":42, "email":"{value}"}`, key, nil},
		{"jsonNeighbor", "{\"api_key\":\n  \"{value}\",\"user\":\"" + wire + "\"}", key, nil},
		{"flag", "token:\r\n  client --client-secret='{value}'", key, nil},
		{"nestedFlag", "token:\n  --password {value}", pw, nil},
		{"shellBare", "--password {value}", pw, nil},
		{"shellDouble", `client --password "{value}" --user ` + wire, pw, nil},
		{"shellSingle", "client --passwd '{value}'", pw, nil},
		{"shellQuoted", "client --password '\n  {value}'", pw, nil},
		{"shellBlank", "cli --passwd '\n\n  {value}'", pw, nil},
		{"shellCRLF", "cli --api-key=\"\r\n\t{value}\"", key, nil},
		{"headerAfterComment", "token:\n  # note\n  Bearer\t{value}", key, nil},
		{"shellReference", "echo $YOUR_API_KEY; client --password {value}", pw, nil},
		{"shellAfterUser", "client --user " + wire + " --token {value}", key, nil},
		{"shellBeforeUser", "client --api-key {value} --user " + wire, key, nil},
		{"shellPasswordBeforeUser", "client --password {value} --user " + wire, pw, nil},
		{"passwordEquals", "client --password={value}", pw, nil},
		{"passwordSeparate", "client --password {value}", pw, nil},
		{"passwdEquals", "client --passwd={value}", pw, nil},
		{"passwdSeparate", "client --passwd {value}", pw, nil},
		{"api-keyEquals", "client --api-key={value}", key, nil},
		{"api-keySeparate", "client --api-key {value}", key, nil},
		{"apikeyEquals", "client --apikey={value}", key, nil},
		{"apikeySeparate", "client --apikey {value}", key, nil},
		{"tokenEquals", "client --token={value}", key, nil},
		{"tokenSeparate", "client --token {value}", key, nil},
		{"secretEquals", "client --secret={value}", key, nil},
		{"secretSeparate", "client --secret {value}", key, nil},
		{"client-secretEquals", "client --client-secret={value}", key, nil},
		{"client-secretSeparate", "client --client-secret {value}", key, nil},
		{"access-keyEquals", "client --access-key={value}", key, nil},
		{"access-keySeparate", "client --access-key {value}", key, nil},
		{"header", "PASSWORD=\r\nAuthorization: Bearer {value}\r\n", key, nil},
		{"authorization", "Authorization: Bearer {value}", key, nil},
		{"bearer", "Bearer {value}", key, nil},
		{"nestedBearer", "secret: Bearer {value}", key, nil},
		{"emptyEquals", "PASSWORD=\n{value}", pw, nil},
		{"emptyEqualsCRLF", "API_KEY= \r\n  {value}", key, nil},
		{"unindented", "secret:\n{value}", key, nil},
		{"otherChild", "secret:\n  contact: {value}", key, nil},
		{"sibling", "account:\n  password:\n  {value}", pw, nil},
		{"prose", "password {value}", pw, nil},
		{"reset", "Reset the password {value}", pw, nil},
		{"echoPassword", "echo password {value}", pw, nil},
		{"echoKey", "echo api_key {value}", key, nil},
		{"send", "send to {value}", "", nil},
		{"contact", "contact: {value}", "", nil},
		{"mkdir", "mkdir -p {value}", "", nil},
		{"short", "client -p {value}", "", nil},
		{"shortQuoted", "client -p '{value}' --user " + wire, "", nil},
		{"user", "client --user {value}", "", nil},
		{"cache", "client --cache-token={value}", key, nil},
		{"unlistedPW", "client --pw={value}", pw, nil},
		{"unlistedSeparate", "client --pw {value}", pw, nil},
		{"unlistedAPI", "client --api_key {value}", key, nil},
		{"emptyLiteral", "API_KEY=", "", nil},
		{"variable", "API_KEY=${OPENAI_API_KEY}", "", nil},
		{"flagVariable", "client --token ${YOUR_API_KEY}", "", nil},
		{"placeholderFirst", "GITHUB_TOKEN=xxx [KEY:typo]", "", []exitcheck.Reason{fill, typo}},
		{"typoFirst", "[KEY:typo] GITHUB_TOKEN=xxx", "", []exitcheck.Reason{typo, fill}},
		{"templateFirst", "YOUR_API_KEY and [KEY:typo]", "", []exitcheck.Reason{fill, typo}},
		{"trailingProse", "[KEY:typo] xxx", "", []exitcheck.Reason{typo, fill}},
		{"mixedAfterLive", wire + " GITHUB_TOKEN=xxx [KEY:typo]", "", []exitcheck.Reason{fill, typo}},
		{"reverseAfterLive", wire + " [KEY:typo] GITHUB_TOKEN=xxx", "", []exitcheck.Reason{typo, fill}},
		{"proseAfterLive", wire + " [KEY:typo] xxx", "", []exitcheck.Reason{typo, fill}},
		{"wholeFiller", "xxx", "", []exitcheck.Reason{fill}},
		{"template", "<api_key>", "", []exitcheck.Reason{fill}},
		{"placeholder", "API_KEY= placeholder", "", []exitcheck.Reason{fill}},
		{"changeme", "API_KEY=changeme", "", []exitcheck.Reason{fill}},
		{"providerTemplate", `{"anthropic_api_key":"<api_key>"}`, "", []exitcheck.Reason{fill}},
		{"maskedPrefix", "Bearer sk-...xxxx", "", []exitcheck.Reason{fill}},
		{"asciiAssignment", "API_KEY=[KEY:...]", "", []exitcheck.Reason{typo}},
		{"asciiHandle", "Bearer [[KEY:openai_test_7f3aQ]]", "", []exitcheck.Reason{typo}},
		{"nestedKey", token.Format(live) + "@example.invalid", "", []exitcheck.Reason{exitcheck.Denied}},
		{"mixedDeleted", wire + " " + token.Format(dead), "", []exitcheck.Reason{exitcheck.Tombstone}},
		{"mixedDenied", wire + " " + token.Format(live), "", []exitcheck.Reason{exitcheck.Denied}},
		{
			"mixedBoundary", "앞 GITHUB_TOKEN=xxx [KEY:typo] ⟦EMAIL:a4c2T⟧ YOUR_API_KEY [PW:typo] xxx", "",
			[]exitcheck.Reason{fill, typo, exitcheck.Missing, fill, typo, fill},
		},
		{
			"sixRefusals", wire + " GITHUB_TOKEN=xxx [KEY:typo] ⟦EMAIL:a4c2T⟧ YOUR_API_KEY [PW:typo] " + token.Format(dead), "",
			[]exitcheck.Reason{fill, typo, exitcheck.Missing, fill, typo, exitcheck.Tombstone},
		},
	}
	return slices.Concat(cases, commandCases(wire))
}

func runCases(t *testing.T, cases []credentialCase) {
	t.Helper()
	const address = "agent@example.invalid"
	email := handle(t, token.EMAIL, "")
	wire := token.Format(email)
	c := exitcheck.Checker{Resolver: vault{
		email: exitcheck.Value(address), handle(t, token.KEY, "github"): exitcheck.Value("fake-key"),
		handle(t, token.PW, "old"): exitcheck.Deleted{},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, _, field := strings.Cut(tc.text, "{value}")
			if !field {
				tc.checkLiteral(t, c)
				return
			}
			form := tc.checkNeighbour(t, c, wire)
			text := strings.Replace(form, "{value}", wire, 1)
			require.Equal(t, tc.kind, exitcheck.CredentialPositions(text)[len(before)])
			for _, dst := range []exitcheck.Destination{exitcheck.ExternalSend("mail"), exitcheck.File("code.go"), exitcheck.File(".env.example"), exitcheck.Command{}} {
				got, b := c.Check(t.Context(), dst, text)
				if _, command := dst.(exitcheck.Command); command || tc.kind == "" {
					require.Nil(t, b)
					require.Equal(t, strings.ReplaceAll(text, wire, address), got.Text)
					continue
				}
				require.Zero(t, got)
				require.NotNil(t, b)
				require.Equal(t, exitcheck.Denied, b.Reason)
				require.Equal(t, len(before), b.Start)
			}
			filler := strings.Replace(form, "{value}", "xxx", 1)
			got, b := c.Check(t.Context(), exitcheck.Command{}, filler)
			if tc.kind == "" {
				require.Nil(t, b)
				require.Equal(t, strings.ReplaceAll(filler, wire, address), got.Text)
				return
			}
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.Equal(t, len(before), b.Start)
		})
	}
}

func (tc credentialCase) checkLiteral(t *testing.T, c exitcheck.Checker) {
	t.Helper()
	text, want := tc.text, tc.reasons
	dst := exitcheck.ExternalSend("mail")
	got, blocks := c.CheckAll(t.Context(), dst, text)
	require.Len(t, blocks, len(want))
	if len(want) == 0 {
		require.Equal(t, text, got.Text)
		return
	}
	require.Zero(t, got)
	for i, b := range blocks {
		require.Equal(t, want[i], b.Reason)
	}
	result, first := c.Check(t.Context(), dst, text)
	require.Zero(t, result)
	require.Equal(t, &blocks[0], first)
}
