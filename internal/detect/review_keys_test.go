package detect_test

import (
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
)

func referenceCases(pat string) []reviewCase {
	aws := "AKIA" + strings.Repeat("AB23", 4)
	const secret = "fakeOpaqueValue"
	const armor = "-----BEGIN RSA " + "PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----"
	fixed := []reviewCase{
		{name: "AWS/CRLF", text: "AWS_ACCESS_KEY_ID=" + aws + "\r\nAWS_SECRET_ACCESS_KEY=" + secret, want: []reviewHit{{detect.Key, 18, 38, false}, {detect.Key, 62, 77, false}}},
		{name: "AWS/bare pair", text: aws + " " + secret, want: []reviewHit{{detect.Key, 0, 20, false}}},
		{name: "AWS/same line", text: "AWS_ACCESS_KEY_ID=" + aws + " AWS_SECRET_ACCESS_KEY=" + secret, want: []reviewHit{{detect.Key, 18, 38, false}}},
		{name: "private key", text: armor, want: []reviewHit{{detect.Key, 0, len(armor), false}}},
		{name: "literal/numeric dollar", text: "TOKEN=opaque!$123", want: []reviewHit{{detect.Key, 6, 17, false}}},
		{name: "literal/registered placeholder", text: "TOKEN=${FAKE}", registry: []detect.Registered{{Type: detect.Key, Normalized: "${FAKE}"}}, want: []reviewHit{{detect.Key, 6, 13, true}}},
		{name: "literal/registered handle", text: handle, registry: []detect.Registered{{Type: detect.Key, Normalized: "github_pat_1234T"}}, want: []reviewHit{{detect.Key, 7, 23, true}}},
	}
	cases := make([]reviewCase, 0, len(fixed)+30)
	cases = append(cases, fixed...)
	for _, ref := range []string{
		"TOKEN=${github_pat_token}", "API_KEY=${npm_lifecycle_script}", "TOKEN=${VAR}",
		"TOKEN=$github_pat_token", handle, "TOKEN=" + handle, "API_KEY=", "KEY=YOUR_API_KEY",
		"TOKEN=xxx", "TOKEN=<api_key>", "TOKEN=changeme", "TOKEN=<github_pat_token>",
	} {
		cases = append(cases, reviewCase{name: "reference/" + ref, text: ref})
		before := ref + " # use "
		cases = append(cases, reviewCase{
			name: "neighbor/" + ref, text: before + pat, provider: "github",
			want: []reviewHit{{detect.Key, len(before), len(before + pat), false}},
		})
	}
	for _, ref := range []string{"$github_pat_token", "${github_pat_token}", "%github_pat_token%"} {
		cases = append(cases,
			reviewCase{name: "prefix/" + ref, text: "export TOKEN=prefix" + ref},
			reviewCase{name: "adjacent/" + ref, text: `TOKEN="` + pat + ref + `"`, provider: "github", want: []reviewHit{{detect.Key, 7, 47, false}}},
		)
	}
	return cases
}

func quotedCases(pat string) []reviewCase {
	const (
		original = "vZ7T!" + "$mB9Kr2xQpN4"
		literal  = "vZ7T" + "$mB9Kr2xQpN4"
	)
	reg := []detect.Registered{{Type: detect.Key, Normalized: original}}
	fixed := []reviewCase{
		{name: "literal/export", text: "export API_KEY='" + original + "'", registry: reg, want: []reviewHit{{detect.Key, 16, 33, true}}},
		{name: "literal/JSON", text: `{"token":"` + original + `"}`, registry: reg, want: []reviewHit{{detect.Key, 10, 27, true}}},
		{name: "literal/double", text: `TOKEN="` + original + `"`, registry: reg, want: []reviewHit{{detect.Key, 7, 24, true}}},
		{name: "literal/padded registered", text: "export API_KEY=' " + literal + " '", registry: []detect.Registered{{Type: detect.Key, Normalized: literal}}, want: []reviewHit{{detect.Key, 17, 33, true}}, padding: "padded"},
		{name: "quoted dollar/PAT", text: "export API_KEY=' vZ7T$" + pat + " '", want: []reviewHit{{detect.Key, 22, 62, false}}, provider: "github", padding: "padded"},
		{name: "quoted dollar/full identifier", text: "$" + pat, want: []reviewHit{{detect.Key, 1, 41, false}}, provider: "github"},
		{name: "quoted dollar/braced full identifier", text: "${" + pat + "}", want: []reviewHit{{detect.Key, 2, 42, false}}, provider: "github"},
		{name: "quoted dollar/single literal", text: "TOKEN='$NAME'", want: []reviewHit{{detect.Key, 7, 12, false}}, padding: "clean"},
		{name: "quoted dollar/single braced literal", text: "TOKEN='${NAME}'", want: []reviewHit{{detect.Key, 7, 14, false}}, padding: "clean"},
	}
	cases := make([]reviewCase, 0, len(fixed)+12)
	cases = append(cases, fixed...)
	for _, pad := range []string{"", " ", "\t"} {
		status := "padded"
		if pad == "" {
			status = "clean"
		}
		for _, value := range []string{original, literal} {
			start := 16 + len(pad)
			cases = append(cases, reviewCase{
				name: "quoted dollar/" + status + "/" + value[:5], text: "export API_KEY='" + pad + value + pad + "'",
				want: []reviewHit{{detect.Key, start, start + len(value), false}}, padding: status,
			})
		}
		for _, value := range []string{"ghp_" + "Abcd", pat} {
			start := 5 + len(pad)
			cases = append(cases, reviewCase{
				name: "quotes/" + status + "/" + value[:5], text: "KEY=\"" + pad + value + pad + "\"",
				want: []reviewHit{{detect.Key, start, start + len(value), false}}, padding: status,
			})
		}
	}
	return cases
}

func providerCases(pat string) []reviewCase {
	body := strings.Repeat("Zq4K2t", 16)
	cases := make([]reviewCase, 0, 13*13)
	for _, key := range []struct{ provider, value string }{
		{"github", pat},
		{"github", "github_pat_" + body[:82]},
		{"openai", "sk-proj-" + body[:74] + "T3BlbkFJ" + body[:74]},
		{"openai", "sk-" + body[:20] + "T3BlbkFJ" + body[:20]},
		{"anthropic", "sk-ant-api03-" + body[:93] + "AA"},
		{"google", "AIza" + body[:35]},
		{"aws", "AKIA" + strings.Repeat("AB23", 4)},
		{"stripe", "sk_live_" + body[:24]},
		{"stripe", "rk_live_" + body[:24]},
		{"slack", "xoxb-" + strings.Repeat("0000000000-", 2) + body[:28]},
		{"slack", "xoxe-" + strings.Repeat("0000000000-", 3) + body[:28]},
		{"gitlab", "glpat-" + body[:20]},
		{"npm", "npm_" + body[:36]},
	} {
		for _, layout := range []struct{ name, before, after string }{
			{"Korean", "확인: ", "."},
			{"tabs", "KEY=\"\t", "\t\""},
			{"export", "export TOKEN='", "' # " + handle},
			{"braced left", "${REF}", ""},
			{"braced right", "", "${REF}"},
			{"percent left", "%REF%", ""},
			{"percent right", "", "%REF%"},
			{"dollar", "", "$REF"},
			{"adjacent quotes", `TOKEN="`, `"'${REF}'`},
			{"JSON", `{"a":"${REF}","b":"`, `"}`},
			{"bearer", "Bearer ", " ${REF}"},
			{"handle", "Bearer " + handle, ""},
			{"trailing handle", "Bearer ", handle},
		} {
			cases = append(cases, reviewCase{
				name: "provider/" + key.provider + "/" + layout.name, text: layout.before + key.value + layout.after,
				provider: key.provider, want: []reviewHit{{detect.Key, len(layout.before), len(layout.before + key.value), false}},
			})
		}
	}
	return cases
}
