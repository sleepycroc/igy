package omo

import (
	_ "embed"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"path/filepath"
	"strings"

	"github.com/sleepycroc/igy/internal/adapter"
)

//go:embed igy.js
var extension string

// ErrBaseURL prevents sending an existing gateway's credentials to a different upstream.
var ErrBaseURL = errors.New("omo provider already has a custom baseUrl; configure its upstream in igy first " +
	"and remove the override from models.json")

type object = map[string]json.RawMessage

func decode(raw []byte) (object, error) {
	doc := object{}
	if raw != nil && (!jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &doc) != nil || doc == nil) {
		return nil, errors.New("invalid omo models.json object")
	}
	return doc, nil
}

func (harness) Configure(f adapter.File, route adapter.Route) ([]byte, error) {
	if filepath.Base(f.Path) == "igy.js" {
		if f.Data != nil {
			return nil, errors.New("omo extensions/igy.js already exists")
		}
		url, err := json.Marshal(route.BaseURL)
		if err != nil {
			return nil, err
		}
		return []byte(strings.Replace(extension, `"IGY_PROXY"`, string(url), 1)), nil
	}
	doc, err := decode(f.Data)
	if err != nil {
		return nil, err
	}
	providers, err := decode(doc["providers"])
	if err != nil {
		return nil, err
	}
	for name, url := range map[string]string{"anthropic": route.BaseURL, "openai": route.BaseURL + "/v1"} {
		if err = setRoute(providers, name, url); err != nil {
			return nil, err
		}
	}
	doc["providers"], err = json.Marshal(providers)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	return append(data, '\n'), err
}

func setRoute(providers object, name, url string) error {
	provider, err := decode(providers[name])
	if err != nil {
		return err
	}
	if current, ok := provider["baseUrl"]; ok {
		var value string
		if json.Unmarshal(current, &value) != nil || value != url {
			return ErrBaseURL
		}
	}
	provider["baseUrl"], err = json.Marshal(url)
	if err != nil {
		return err
	}
	providers[name], err = json.Marshal(provider)
	return err
}
