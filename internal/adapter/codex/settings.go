package codex

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"path/filepath"

	"github.com/BurntSushi/toml"

	"github.com/sleepycroc/igy/internal/adapter"
)

var (
	errHooks    = errors.New("invalid Codex hooks.json")
	errProvider = errors.New("invalid Codex config or conflicting provider; " +
		"igy needs model_provider and model_providers.igy")
)

func (h harness) Configure(f adapter.File, route adapter.Route) ([]byte, error) {
	switch filepath.Base(f.Path) {
	case "codex":
		return adapter.LaunchScript("codex"), nil
	case "config.toml":
		return provider(f.Data, route.BaseURL)
	case "hooks.json":
		return hooks(f.Data)
	default:
		return nil, adapter.ErrDisconnected
	}
}

// Keep comments and unrelated tables byte-for-byte. Parsing the combined
// document also rejects duplicate keys and sealed inline provider tables.
func provider(original []byte, base string) ([]byte, error) {
	data := `model_provider = "igy"
` + string(original) + `
[model_providers.igy]
name = "igy"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
base_url = "` + base + `/v1"
`
	var doc struct {
		Base *string `toml:"openai_base_url"`
	}
	if _, err := toml.Decode(data, &doc); err != nil || doc.Base != nil {
		return nil, errProvider
	}
	return []byte(data), nil
}

type handler struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

func hooks(data []byte) ([]byte, error) {
	doc := map[string]json.RawMessage{}
	if len(data) != 0 && (!jsontext.Value(data).IsValid() || json.Unmarshal(data, &doc) != nil || doc == nil) {
		return nil, errHooks
	}
	events := map[string][]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok && (json.Unmarshal(raw, &events) != nil || events == nil) {
		return nil, errHooks
	}
	scrub := handler{"command", "igy scrub codex --hook", 30}
	for event, commands := range map[string][]handler{
		"UserPromptSubmit": {{"command", "igy hook codex UserPromptSubmit", 30}, scrub},
		"PreToolUse":       {{"command", "igy hook codex PreToolUse", 30}},
		"PostToolUse":      {{"command", "igy hook codex PostToolUse", 30}, scrub},
		"Stop":             {scrub},
		"SessionEnd":       {{"command", scrub.Command, 3}},
	} {
		group, err := json.Marshal(map[string][]handler{"hooks": commands})
		if err != nil {
			return nil, err
		}
		events[event] = append(events[event], group)
	}
	raw, err := json.Marshal(events)
	if err != nil {
		return nil, err
	}
	doc["hooks"] = raw
	return json.MarshalIndent(doc, "", "  ")
}
