// Package detect locates secrets and personal data without network access.
//
// Vendored Gitleaks rule IDs (revision and MIT terms in THIRD_PARTY_NOTICES):
// openai-api-key, anthropic-api-key, anthropic-admin-api-key, gcp-api-key,
// github-pat, github-fine-grained-pat, aws-access-token, stripe-access-token,
// slack-bot-token, slack-user-token, slack-app-token, gitlab-pat,
// gitlab-pat-routable, npm-access-token, private-key.
//
// Rules are adapted for inline text: no entropy filters or path allowlists,
// and distinctive prefixes also match short copies for truncation diagnostics.
package detect

import (
	"regexp"
	"strings"
)

type keyRule struct {
	length   *regexp.Regexp
	provider string
	prefix   string
	body     string
	minimum  int
}

// Length checks apply to the suffix only. OpenAI project tokens accept
// either side of the embedded marker in the short or long form.
var keyRules = []keyRule{
	{regexp.MustCompile(`^.{95}$`), "anthropic", `sk-ant-(?:api03-|admin01-)?`, `[\w-]+`, 95},
	{regexp.MustCompile(`^(.{124}|.{140}|.{156})$`), "openai", `sk-(?:proj|svcacct|admin)-`, `[\w-]+`, 124},
	{regexp.MustCompile(`^.{48}$`), "openai", `sk-`, `[a-zA-Z0-9]{16,}`, 48},
	{regexp.MustCompile(`^.{35}$`), "google", `AIza`, `[\w-]{6,}`, 35},
	{regexp.MustCompile(`^.{82}$`), "github", `github_pat_`, `\w+`, 82},
	{regexp.MustCompile(`^.{36}$`), "github", `ghp_`, `[0-9a-zA-Z]+`, 36},
	{regexp.MustCompile(`^.{16}$`), "aws", `A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA`, `[A-Z0-9]{8,}`, 16},
	{regexp.MustCompile(`^.{10,99}$`), "stripe", `(?:sk|rk)_(?:test|live|prod)_`, `[a-zA-Z0-9]+`, 10},
	{regexp.MustCompile(`^\d{10,13}-\d{10,13}[a-zA-Z0-9-]*$`), "slack", `xoxb-`, `[0-9][a-zA-Z0-9-]+`, 21},
	{regexp.MustCompile(`^(\d{10,13}-){3}[\w-]{28,34}$`), "slack", `xox[pe]-`, `\d[\w-]+`, 61},
	{regexp.MustCompile(`^\d-[A-Za-z0-9]+-\d+-[a-zA-Z0-9]+$`), "slack", `xapp-`, `\d-[\w-]+`, 7},
	{regexp.MustCompile(`^(.{20}|.{27,300}\.[0-9a-z]{9})$`), "gitlab", `glpat-`, `[\w-]+(?:\.[0-9a-z]{9})?`, 20},
	{regexp.MustCompile(`^.{36}$`), "npm", `npm_`, `[a-zA-Z0-9]{8,}`, 36},
}

var (
	privateKey = regexp.MustCompile(`-----BEGIN ([ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?)-----` +
		`(?s:.+?)-----END ([ A-Z0-9_-]*PRIVATE KEY(?: BLOCK)?)-----`)
	keyPattern = compileKeys()
)

// One pass over the input. Each alternative captures just its prefix.
func compileKeys() *regexp.Regexp {
	parts := make([]string, len(keyRules))
	for i, rule := range keyRules {
		parts[i] = "(" + rule.prefix + ")" + rule.body
	}
	return regexp.MustCompile(`\b(?:` + strings.Join(parts, "|") + `)`)
}
