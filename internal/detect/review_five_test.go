package detect_test

import "github.com/sleepycroc/igy/internal/detect"

// Split synthetic credentials at their prefixes so source scanners don't
// treat the exact runtime inputs from the review as live credentials.
func reviewFiveCases() []reviewCase {
	return []reviewCase{
		{name: "F10", text: "data:application/octet-stream;base64,/WJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ=="},
		{name: "F11", text: "data:application/octet-stream;base64,QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12025550123"},
		{name: "F12", text: "https://example.invalid/#base64=/WJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ== +12345678", want: []reviewHit{{detect.Phone, 101, 110, false}}},
		{
			name: "env-clean", text: "API_KEY='\u2003t8$fakeAA\t'",
			want: []reviewHit{{detect.Key, 12, 21, false}}, padding: "padded",
		},
		{name: "env-placeholder", text: "API_KEY='${VAR}'"},
		{
			name: "env-dblpad", text: "GOOGLE_API_KEY=\" \tAIza" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2\t \"",
			want: []reviewHit{{detect.Key, 18, 57, false}}, provider: "google", lastPrefix: "AIza", padding: "padded",
		},
		{
			name: "json-pat", text: "{\"token\":\"run$ghp_" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2F\"}",
			want: []reviewHit{{detect.Key, 14, 54, false}}, provider: "github", lastPrefix: "ghp_", padding: "clean",
		},
		{
			name: "json-stripe", text: "{\"key\":\" sk_live_" + "Qm7w2FQm7w2FQm7w2FQm7w2F \",\"token\":\"${REF}\"}",
			want: []reviewHit{{detect.Key, 9, 41, false}}, provider: "stripe", lastPrefix: "sk_live_", padding: "padded",
		},
		{
			name: "yaml", text: "token: ' \t$npm_" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2F ' # fake",
			want: []reviewHit{{detect.Key, 11, 51, false}}, provider: "npm", lastPrefix: "npm_", padding: "padded",
		},
		{
			name: "yaml-ant", text: "api_key: \" sk-ant-api03-" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2 \"",
			want: []reviewHit{{detect.Key, 11, 119, false}}, provider: "anthropic", lastPrefix: "sk-ant-api03-", padding: "padded",
		},
		{
			name: "shell-escape", text: "export TOKEN=\"foo\\$ghp_" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2F\"",
			want: []reviewHit{{detect.Key, 19, 59, false}}, provider: "github", lastPrefix: "ghp_", padding: "clean",
		},
		{
			name: "shell-concat", text: "export TOKEN='x$'\"glpat-" + "Qm7w2FQm7w2FQm7w2FQm\"",
			want:     []reviewHit{{detect.Key, 14, 16, false}, {detect.Key, 18, 44, false}},
			provider: "gitlab", lastPrefix: "glpat-", padding: "clean",
		},
		{
			name: "shell-aws", text: "export AWS_ACCESS_KEY_ID=' \tAKIA" + "7U4T7U4T7U4T7U4T '\r\n",
			want: []reviewHit{{detect.Key, 28, 48, false}}, provider: "aws", lastPrefix: "AKIA", padding: "padded",
		},
		{
			name: "hdr-openai", text: "Authorization: Bearer sk-proj-" + "Qm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7wT3BlbkFJQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w2FQm7w\r\n",
			want: []reviewHit{{detect.Key, 22, 154, false}}, provider: "openai", lastPrefix: "sk-proj-",
		},
		{
			name: "hdr-aws", text: "X-API-Key: 'AKIA" + "7U4T7U4T7U4T7U4T'",
			want: []reviewHit{{detect.Key, 12, 32, false}}, provider: "aws", lastPrefix: "AKIA", padding: "clean",
		},
		{name: "hash-card", text: "https://example.invalid/#/cards/4111111111111111", want: []reviewHit{{detect.Card, 32, 48, false}}},
		{name: "hash-rrn", text: "https://example.invalid/#/people/9001011000006", want: []reviewHit{{detect.RRN, 33, 46, false}}},
		{name: "query-rrn", text: "https://example.invalid/?rrn=900101-1000006", want: []reviewHit{{detect.RRN, 29, 43, false}}},
		{name: "data2", text: "data:application/octet-stream;base64,QUJDQUJDQUJDQUJD+12025550123/abcZGVm 010-0000-0000", want: []reviewHit{{detect.Phone, 74, 87, false}}},
		{name: "kr-mix", text: "연락: +82 10-0000-0000, O'Connor@sample.invalid.", want: []reviewHit{{detect.Phone, 8, 24, false}, {detect.Email, 26, 49, false}}},
		{name: "kr-card", text: "카드: 4111 1111 1111 1111 / 번호 900101-1000006", want: []reviewHit{{detect.Card, 8, 27, false}, {detect.RRN, 37, 51, false}}},
		{name: "kr-url", text: "확인 https://example.invalid/?blob=QUJDQUJDQUJDQUJD+12025550123/abcZGVm 전화 +12025550123", want: []reviewHit{{detect.Phone, 81, 93, false}}},
		{name: "name-var", text: "TOKEN=$sk_live_secret_token"},
		{name: "url-compact", text: "https://example.invalid/contact/01000000000?data=QWJjQWJjQWJjQWJjQWJjQWJjQWJjQWJj+12345678/AAZGF0ZGF0ZGF0ZGF0ZGF0YQ", want: []reviewHit{{detect.Phone, 32, 43, false}}},
	}
}
