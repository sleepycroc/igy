package exitcheck_test

import (
	"testing"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestCredentialPositionNine(t *testing.T) {
	t.Parallel()
	runCases(t, []credentialCase{
		{"envTight", "DB_PASSWORD ={value}\n", token.PW, nil},
		{"envTrailing", "API_KEY = {value} # config\n", token.KEY, nil},
		{"envSpaced", "DB_PASSWORD = {value} # config\n", token.PW, nil},
		{"envProgram", "env API_KEY={value} client", token.KEY, nil},
		{"jsonHeader", `{"headers":{"Authorization":"Bearer {value}"}}`, token.KEY, nil},
		{"headerLong", `curl --header='Authorization: Bearer {value}' https://example.invalid`, token.KEY, nil},
		{"shellScript", `sh -c 'client --password {value}'`, token.PW, nil},
		{"flagQuote", `client "--password"={value}`, token.PW, nil},
		{"ordinaryRef", "TOKEN=$TOKEN cp -p {value} backup", token.KEY, nil},
		{"ordinaryRefStop", "TOKEN=$TOKEN client -- --password {value}", token.PW, nil},
	})
}

func TestConservativeFallback(t *testing.T) {
	t.Parallel()
	live := token.Format(handle(t, token.EMAIL, ""))
	block := []exitcheck.Reason{exitcheck.Placeholder}
	runCases(t, []credentialCase{
		{"nested", `runner -c 'helper --PaSsWoRd : changeme'`, "", block},
		{"encoded", `{"cmd":"wrapper -c \"helper --client-secret : xxx\""}`, "", block},
		{"field", "DB_PASSWORD -> [redacted] placeholder", "", block},
		{"authorization", "AUTHORIZATION => custom replace_me", "", block},
		{"bearer", "Bearer unusual-prefix xxx", "", block},
		{"acrossHandle", "API_KEY => " + live + " xxx", "", block},
		{"afterHandle", live + " wrapper --token : xxx", "", block},
		{"preciseWins", "TOKEN=$TOKEN client --password xxx", "", block},
		{"nextLine", "API_KEY=safe\nmkdir -p xxx", "", block},
		{"nextCommand", "TOKEN=value; mkdir -p xxx", "", block},
		{"ordinary", "TOKEN=$TOKEN mkdir -p xxx", "", block},
	})
}
