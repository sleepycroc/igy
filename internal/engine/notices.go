package engine

import (
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

const deletedNotice = "[igy] blocked: deleted value. Request a new token."

func maskedNotice(f detect.Finding, source Source, handle string) string {
	return "[igy] masked: " + description(f) + " in " + string(source) + " -> " + handle + keyStatus(f)
}

func description(f detect.Finding) string {
	switch f.Type {
	case detect.Password:
		return "password"
	case detect.Email:
		return "email"
	case detect.Phone:
		return "phone"
	case detect.Card:
		return "card"
	case detect.RRN:
		return "RRN"
	case detect.Name:
		return "name"
	case detect.Key:
		provider := map[string]string{
			"openai": "OpenAI", "anthropic": "Anthropic", "github": "GitHub", "google": "Google",
			"aws": "AWS", "stripe": "Stripe", "slack": "Slack", "gitlab": "GitLab", "npm": "npm",
		}[f.Provider]
		if provider != "" {
			return provider + " key"
		}
		return "key"
	}
	return "value"
}

// Only registrations and self-identifying keys were visible at the
// enclosing boundary. Assignment-only discoveries use their own quotes.
func (msg message) keyStatus(f detect.Finding, handle string) detect.KeyStatus {
	status := f.Status
	if msg.boundary.Quoted && f.Type == detect.Key && (msg.metadata[handle].Type == token.KEY || status.Prefix != "") &&
		(f.Start == 0 || f.End == len(msg.text)) {
		status.Quoted = true
		if strings.TrimSpace(msg.text) == msg.text[f.Start:f.End] {
			status.Whitespace = msg.boundary.Padding
		}
	}
	return status
}

func keyStatus(f detect.Finding) string {
	if f.Type != detect.Key {
		return ""
	}
	var status string
	if f.Purpose != "" && f.Purpose != "unknown" {
		status = ", " + f.Purpose
	}
	switch {
	case f.Status.Truncated:
		status += ", truncated"
	case f.Status.ExpectedLength:
		status += ", format OK"
	case f.Status.Prefix != "":
		status += ", unexpected length"
	default:
		status += ", unknown format"
	}
	if f.Status.Quoted {
		status += ", quoted"
	}
	if f.Status.Whitespace {
		status += ", surrounding whitespace"
	}
	return status
}

func blockedNotice(b *exitcheck.Block) string {
	parts := make([]string, 1, len(b.Candidates)+1)
	parts[0] = "[igy] blocked: " + string(b.Reason) + ". " + b.Guidance
	for _, candidate := range b.Candidates {
		parts = append(parts, token.Format(candidate))
	}
	return strings.Join(parts, " ")
}
