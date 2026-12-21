package detect_test

import (
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
)

func reviewFourCases(pat string) []reviewCase {
	const (
		url     = "https://example.invalid/"
		percent = "vZ7T%region%Kr2xQpN4"
		data    = "data:application/octet-stream;base64,"
		blob    = "QUJDQUJDQUJDQUJD+12025550123/abcZGVm"
		card    = "QUJD/4111111111111111/AA"
		rrn     = "QUJD/9001011000006/A"
	)
	// Exact blocker inputs, including provider-like names in whole placeholders.
	cases := []reviewCase{
		{name: "literal/percent", text: "export API_KEY='" + percent + "'", want: []reviewHit{{detect.Key, 16, 36, false}}},
		{name: "literal/angle", text: "export API_KEY='vZ7T<mB9>Kr2xQpN4'", want: []reviewHit{{detect.Key, 16, 33, false}}},
		{name: "literal/mixed", text: "export API_KEY='vZ7T!$mB9Kr2xQpN4%dev%vY7x'", want: []reviewHit{{detect.Key, 16, 42, false}}},
		{name: "literal/password percent", text: "PASSWORD='" + percent + "'", want: []reviewHit{{detect.Password, 10, 30, false}}},
		{name: "placeholder/quoted", text: "KEY='${VAR}'"},
		{name: "placeholder/padded", text: "KEY=' ${VAR} '"},
		{name: "placeholder/github", text: "TOKEN='${github_pat_token}'"},
		{name: "placeholder/npm", text: "API_KEY='${npm_lifecycle_script}'"},
		{name: "placeholder/Korean", text: "설정: '${npm_lifecycle_script}'"},
		{name: "placeholder/unquoted", text: "KEY=${VAR}"},
		{name: "placeholder/double", text: `API_KEY="${VAR}"`},
		{name: "route/mobile", text: url + "#/contact/01000000000", want: []reviewHit{{detect.Phone, 34, 45, false}}},
		{name: "route/mobile alternate", text: url + "#/contact/01012345678", want: []reviewHit{{detect.Phone, 34, 45, false}}},
		{name: "route/next", text: url + "?next=/contact/01000000000", want: []reviewHit{{detect.Phone, 39, 50, false}}},
		{name: "route/card", text: url + "#/wallet/4111111111111111", want: []reviewHit{{detect.Card, 33, 49, false}}},
		{name: "route/RRN", text: url + "#/users/9001011000006", want: []reviewHit{{detect.RRN, 32, 45, false}}},
		{name: "route/card redirect", text: url + "?to=/wallet/4111111111111111", want: []reviewHit{{detect.Card, 36, 52, false}}},
		{name: "route/RRN redirect", text: url + "?to=/users/9001011000006", want: []reviewHit{{detect.RRN, 35, 48, false}}},
		{name: "route/registered", text: url + "#/contact/01000000000", registry: []detect.Registered{{Type: detect.Phone, Normalized: "+821000000000"}}, want: []reviewHit{{detect.Phone, 34, 45, true}}},
		{name: "literal/registered percent", text: "export API_KEY='" + percent + "'", registry: []detect.Registered{{Type: detect.Key, Normalized: percent}}, want: []reviewHit{{detect.Key, 16, 36, true}}},
		{name: "route/formatted", text: url + "#/contact/010-0000-0000", want: []reviewHit{{detect.Phone, 34, 47, false}}},
		{name: "route/contacts", text: url + "#/contacts/01000000000", want: []reviewHit{{detect.Phone, 35, 46, false}}},
		{name: "text/tel", text: "연락처: tel+12025550120", want: []reviewHit{{detect.Phone, 14, 26, false}}},
		{name: "route/email observed", text: url + "contact/fake@sample.invalid", want: []reviewHit{{detect.Email, 6, 51, false}}},
		// Representative layouts for the additional manual probes described in review 4.
		{name: "payload/CSV", text: url + "," + blob},
		{name: "payload/query", text: url + "?data=" + blob},
		{name: "payload/phone neighbor", text: blob + " 연락처: +12025550123", want: []reviewHit{{detect.Phone, 48, 60, false}}},
		{name: "payload/data card", text: data + card},
		{name: "payload/data RRN", text: data + rrn},
		{name: "payload/card neighbor", text: data + card + " 010-0000-0000", want: []reviewHit{{detect.Phone, 62, 75, false}}},
		{name: "payload/RRN neighbor", text: data + rrn + " 010-0000-0000", want: []reviewHit{{detect.Phone, 58, 71, false}}},
		{name: "text/phone email", text: "전화: 010-0000-0000 메일: fake@sample.invalid", want: []reviewHit{{detect.Phone, 8, 21, false}, {detect.Email, 30, 49, false}}},
		{name: "text/card RRN", text: "카드: 4111-1111-1111-1111 주민: 900101-1000006", want: []reviewHit{{detect.Card, 8, 27, false}, {detect.RRN, 36, 50, false}}},
		{name: "query/RRN", text: url + "?id=900101-1000006", want: []reviewHit{{detect.RRN, 28, 42, false}}},
		{name: "query/email", text: url + "?email=O'Connor@sample.invalid", want: []reviewHit{{detect.Email, 31, 54, false}}},
	}
	return slices.Concat(cases, reviewFourKeyLayouts(pat))
}

func reviewFourKeyLayouts(pat string) []reviewCase {
	body := strings.Repeat("Zq4K2t", 16)
	aws := "AKIA" + strings.Repeat("AB23", 4)
	gitlab := "glpat-" + body[:20]
	const prefix = `export TOKEN='x$'"`
	cases := make([]reviewCase, 0, 18)
	cases = append(cases,
		reviewCase{name: "literal/unicode padding", text: "API_KEY='\u2003\tvZ7T$mB9Kr2xQpN4\t\u2003'", padding: "padded", want: []reviewHit{{detect.Key, 13, 29, false}}},
		reviewCase{name: "literal/double percent", text: `API_KEY="vZ7T%region%Kr2xQpN4"`, want: []reviewHit{{detect.Key, 9, 29, false}}},
		reviewCase{name: "literal/POSIX percent", text: `export API_KEY=vZ7T%region%Kr2xQpN4`, want: []reviewHit{{detect.Key, 15, 35, false}}},
		reviewCase{name: "literal/adjacent GitLab", text: prefix + gitlab + `"`, want: []reviewHit{{detect.Key, 14, 16, false}, {detect.Key, 18, 44, false}}},
		reviewCase{name: "header/reference", text: "Authorization: Bearer ${github_pat_token}"},
		reviewCase{name: "placeholder/Windows", text: "set TOKEN=%github_pat_token%"},
	)
	for _, layout := range []struct{ name, before, key, after, provider string }{
		{"Google", "GOOGLE_API_KEY=\"\t", "AIza" + body[:35], "\t\"", "google"},
		{"JSON GitHub", `{"token":"$`, pat, `"}`, "github"},
		{"JSON Stripe", `{"token":" `, "sk_live_" + body[:24], ` "}`, "stripe"},
		{"YAML npm", `token: "$`, "npm_" + body[:36], `"`, "npm"},
		{"YAML Anthropic", `token: " `, "sk-ant-api03-" + body[:93] + "AA", ` "`, "anthropic"},
		{"escaped dollar", `export TOKEN="\$`, pat, `"`, "github"},
		{"CRLF AWS", "export AWS_ACCESS_KEY_ID='", aws, "'\r\n", "aws"},
		{"Bearer project", "Bearer ", "sk-proj-" + body[:58] + "T3BlbkFJ" + body[:58], "", "openai"},
		{"AWS header", "Authorization: '", aws, "'", "aws"},
		{"quoted tab PAT", "export API_KEY='\tvZ7T$", pat, "\t'", "github"},
		{"Slack user", "Bearer ", "xoxp-" + strings.Repeat("0000000000-", 3) + body[:28], "", "slack"},
		{"Slack app", "Bearer ", "xapp-" + "1-FAKE-0-FAKE", "", "slack"},
	} {
		cases = append(cases, reviewCase{
			name: "layout/" + layout.name, text: layout.before + layout.key + layout.after, provider: layout.provider,
			want: []reviewHit{{detect.Key, len(layout.before), len(layout.before + layout.key), false}},
		})
	}
	return cases
}
