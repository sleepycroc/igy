package exitcheck_test

import (
	"slices"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

// Both decoded shell commands and their serialized tool arguments reach
// exitcheck. A filler must veto the entire call, including a separate email.
func commandCases(wire string) []credentialCase {
	const (
		pw  = token.PW
		key = token.KEY
	)
	block := []exitcheck.Reason{exitcheck.Placeholder}
	cases := []credentialCase{
		{"proxyPadded", `client --user ` + wire + ` --password " {value} "`, pw, nil},
		{"proxyEquals", `client --api-key='  {value}  '`, key, nil},
		{"proxyArray", `{"command":["prog","--user","` + wire + `","--password"," {value} "]}`, pw, nil},
		{"proxyToken", `["prog","--token", "{value}"]`, key, nil},
		{"proxyEscaped", `{"cmd":"prog --password \" {value} \""}`, pw, nil},
		{"proxyTab", `["sh","-c","probe --password\tchangeme --user \"$1\"","sh","` + wire + `"]`, "", block},
		{"decodedTab", "probe --password\tchangeme --user " + wire, "", block},
		{"quotedFlag", `probe --user ` + wire + ` "--password" "changeme"`, "", block},
		{"quotedFlagJSON", `{"cmd":"probe --user ` + wire + ` \"--password\" \"changeme\""}`, "", block},
		{"paddedChangeme", `probe --password " changeme"`, "", block},
		{"quotedOption", `probe '--password' '{value}'`, pw, nil},
		{"multilineArray", "[\"prog\",\r\n  \"--token\",\n  \" {value}\"]", key, nil},
		{"arrayShort", `["mkdir","-p","{value}"]`, "", nil},
		{"arrayUnlisted", `["client","--pw","{value}"]`, pw, nil},
		{"arrayWord", `["echo","password","{value}"]`, pw, nil},
		{"arrayNotWholeFlag", `["echo","some --password","{value}"]`, pw, nil},
		{"literalShort", "probe -p {value} --user " + wire, "", nil},
		{"quotedShort", `probe "-p" "changeme"`, "", nil},
		{"ordinaryCopy", "cp -p placeholder backup", "", nil},
		{"arrayPositional", `["echo","xxx"]`, "", nil},
		{"arrayUser", `["--password","fake","--user","{value}"]`, pw, nil},
	}
	options := []struct {
		name string
		kind token.Type
	}{
		{"password", pw},
		{"passwd", pw},
		{"api-key", key},
		{"apikey", key},
		{"token", key},
		{"secret", key},
		{"client-secret", key},
		{"access-key", key},
	}
	cases = slices.Grow(cases, 5*len(options))
	for _, opt := range options {
		flag := "--" + opt.name
		cases = append(cases,
			credentialCase{opt.name + "Tab", "cli " + flag + "\t{value}", opt.kind, nil},
			credentialCase{opt.name + "Spaces", "cli " + flag + "   {value}", opt.kind, nil},
			credentialCase{opt.name + "Padded", "cli " + flag + "=\"  {value} \"", opt.kind, nil},
			credentialCase{opt.name + "Argv", `["cli","` + flag + `","{value}"]`, opt.kind, nil},
			credentialCase{opt.name + "EscapedTab", `{"cmd":"cli ` + flag + `\t{value}"}`, opt.kind, nil},
		)
	}
	return cases
}
