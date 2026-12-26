package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

func TestDetectProviderFormats(t *testing.T) {
	t.Parallel()
	fake := func(n int) string { return strings.Repeat("A", n) }
	for _, tc := range []struct {
		name, provider, prefix, suffix string
	}{
		{"project", "openai", "sk-proj-", fake(58) + "T3BlbkFJ" + fake(58)},
		{"classic", "openai", "sk-", fake(20) + "T3BlbkFJ" + fake(20)},
		{"anthropic", "anthropic", "sk-ant-api03-", fake(95)},
		{"admin", "anthropic", "sk-ant-admin01-", fake(95)},
		{"Google", "google", "AIza", fake(35)},
		{"classic PAT", "github", "ghp_", fake(36)},
		{"classic PAT ending xXx", "github", "ghp_", "Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7xXx"},
		{"fine grained", "github", "github_pat_", fake(82)},
		{"AWS", "aws", "AKIA", fake(16)},
		{"Stripe", "stripe", "rk_live_", fake(24)},
		{"Slack bot", "slack", "xoxb-", strings.Repeat("0", 10) + "-" + strings.Repeat("0", 10) + "-FAKE"},
		{"Slack app", "slack", "xapp-", "1-FAKE-0-FAKE"},
		{"Slack user", "slack", "xoxp-", strings.Repeat("0000000000-", 3) + fake(28)},
		{"GitLab", "gitlab", "glpat-", fake(20)},
		{"GitLab routable", "gitlab", "glpat-", fake(27) + ".000000000"},
		{"npm", "npm", "npm_", fake(36)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.prefix + tc.suffix
			text := "use " + key + ";"
			got := detect.Detect(text, detect.Options{})
			require.Len(t, got, 1)
			f := got[0]
			require.Equal(t, detect.Key, f.Type)
			require.Equal(t, tc.provider, f.Provider)
			require.Equal(t, detect.Prefix, f.ProviderEvidence)
			require.Equal(t, detect.KeyStatus{Prefix: tc.prefix, ExpectedLength: true}, f.Status)
			require.Equal(t, key, text[f.Start:f.End])
		})
	}
}

func TestDetectPrivateKeyIncludesArmor(t *testing.T) {
	t.Parallel()
	block := "-----BEGIN RSA " + "PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----"
	text := "before\n" + block + "\nafter"
	got := detect.Detect(text, detect.Options{})
	require.Len(t, got, 1)
	require.Equal(t, detect.Key, got[0].Type)
	require.Equal(t, block, text[got[0].Start:got[0].End])
	require.Equal(t, "unknown", got[0].Provider)
}

func TestDetectAttributionAndStatus(t *testing.T) {
	t.Parallel()
	short := "ghp_" + "FAKE"
	stripe := "sk_test_" + strings.Repeat("A", 20)
	for _, tc := range []struct {
		name, text, label, value, provider, purpose string
		source, purposeSource                       detect.Evidence
		status                                      detect.KeyStatus
	}{
		{
			"variable", "export OPENAI_API_KEY_TEST=opaqueFake", "", "opaqueFake", "openai", "test",
			detect.Context, detect.Context,
			detect.KeyStatus{},
		},
		{
			"filename", "API_KEY=opaqueFake", "", "opaqueFake", "unknown", "prod",
			detect.Unknown, detect.Context,
			detect.KeyStatus{},
		},
		{
			"prefix", "OPENAI_API_KEY_LIVE=" + stripe, "", stripe, "stripe", "test",
			detect.Prefix, detect.Prefix,
			detect.KeyStatus{Prefix: "sk_test_", ExpectedLength: true},
		},
		{
			"label", "OPENAI_API_KEY=" + stripe, "github dev", stripe, "github", "dev",
			detect.Label, detect.Label,
			detect.KeyStatus{Prefix: "sk_test_", ExpectedLength: true},
		},
		{
			"quoted short", "KEY='" + short + "' # fake", "", short, "github", "prod",
			detect.Prefix, detect.Context,
			detect.KeyStatus{Prefix: "ghp_", Quoted: true, Truncated: true},
		},
		{
			"whitespace", "  " + stripe + "\t", "", stripe, "stripe", "test",
			detect.Prefix, detect.Prefix,
			detect.KeyStatus{Prefix: "sk_test_", ExpectedLength: true, Whitespace: true},
		},
		{
			"stray quote", "KEY=\" " + short + " ", "", short, "github", "prod",
			detect.Prefix, detect.Context,
			detect.KeyStatus{Prefix: "ghp_", Quoted: true, Whitespace: true, Truncated: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := detect.Detect(tc.text, detect.Options{Filename: "/tmp/.env.prod", Label: tc.label})
			start := strings.Index(tc.text, tc.value)
			require.Equal(t, []detect.Finding{{
				Start: start, End: start + len(tc.value), Type: detect.Key,
				Provider: tc.provider, ProviderEvidence: tc.source, Purpose: tc.purpose, PurposeEvidence: tc.purposeSource,
				Status: tc.status,
			}}, got)
		})
	}
}

func TestKeyReferencesAndHandlesStayVisible(t *testing.T) {
	t.Parallel()
	key := "ghp_" + strings.Repeat("A", 36)
	for _, ref := range []string{
		"TOKEN=${github_pat_token}", "API_KEY=${npm_lifecycle_script}",
		"TOKEN=$github_pat_token", "⟦KEY:github_pat_1234T⟧", "TOKEN=<github_pat_token>",
		"TOKEN=⟦KEY:github_pat_1234T⟧", "TOKEN=prefix-${github_pat_token}",
	} {
		t.Run(ref, func(t *testing.T) {
			text := ref + " # use " + key
			got := detect.Detect(text, detect.Options{})
			require.Len(t, got, 1)
			require.Equal(t, detect.Key, got[0].Type)
			require.Equal(t, len(text)-len(key), got[0].Start)
			require.Equal(t, len(text), got[0].End)
		})
	}
}

func TestQuotedKeyWhitespace(t *testing.T) {
	t.Parallel()
	key := "ghp_" + strings.Repeat("A", 36)
	for _, pad := range []string{"", "\t", "\u00a0", "\u2003"} {
		t.Run("padding="+pad, func(t *testing.T) {
			text := "KEY=\"" + pad + key + pad + "\""
			got := detect.Detect(text, detect.Options{})
			require.Len(t, got, 1)
			require.Equal(t, key, text[got[0].Start:got[0].End])
			require.Equal(t, detect.KeyStatus{
				Prefix: "ghp_", ExpectedLength: true, Quoted: true, Whitespace: pad != "",
			}, got[0].Status)
		})
	}
}
