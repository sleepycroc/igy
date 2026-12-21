package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// ErrInvalidConfig identifies a file that must not be used, even partially.
var ErrInvalidConfig = errors.New("invalid igy configuration")

// Policy lists the explicit exceptions to the default restore policy.
type Policy struct {
	AllowedPaths []string `toml:"allowed_paths"`
}

// Proxy holds the loopback listener and upstream roots, excluding the API route.
type Proxy struct {
	Listen           netip.AddrPort
	AnthropicBaseURL url.URL
	OpenAIBaseURL    url.URL
}

type document struct {
	Proxy struct {
		Listen           string `toml:"listen"`
		AnthropicBaseURL string `toml:"anthropic_base_url"`
		OpenAIBaseURL    string `toml:"openai_base_url"`
	} `toml:"proxy"`
	Policy Policy `toml:"policy"`
}

func parse(data []byte) (Config, error) {
	var doc document
	doc.Proxy.Listen = "127.0.0.1:8080"
	doc.Proxy.AnthropicBaseURL = "https://api.anthropic.com"
	doc.Proxy.OpenAIBaseURL = "https://api.openai.com"
	md, err := toml.Decode(string(data), &doc)
	if err != nil {
		// Decoder diagnostics can include literal values from the user's file.
		return Config{}, fmt.Errorf("%w: malformed TOML or wrong value type", ErrInvalidConfig)
	}
	if unknown := md.Undecoded(); len(unknown) != 0 {
		return Config{}, fmt.Errorf("%w: unknown key %s", ErrInvalidConfig, unknown[0])
	}
	// The decoder also matches struct tags case-insensitively; our schema does not.
	for _, key := range md.Keys() {
		for _, part := range key {
			if strings.Trim(part, "abcdefghijklmnopqrstuvwxyz_") != "" {
				return Config{}, fmt.Errorf("%w: unknown key %s", ErrInvalidConfig, key)
			}
		}
	}
	for i, path := range doc.Policy.AllowedPaths {
		if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
			return Config{}, fmt.Errorf("%w: policy.allowed_paths[%d] must be an absolute path", ErrInvalidConfig, i)
		}
		doc.Policy.AllowedPaths[i] = filepath.Clean(path)
	}
	listen, err := netip.ParseAddrPort(doc.Proxy.Listen)
	if err != nil || !listen.Addr().IsLoopback() || listen.Port() == 0 {
		return Config{}, fmt.Errorf("%w: proxy.listen must be a loopback IP with a nonzero port", ErrInvalidConfig)
	}
	anthropic, err := baseURL(doc.Proxy.AnthropicBaseURL, "proxy.anthropic_base_url")
	if err != nil {
		return Config{}, err
	}
	openai, err := baseURL(doc.Proxy.OpenAIBaseURL, "proxy.openai_base_url")
	if err != nil {
		return Config{}, err
	}
	proxy := Proxy{AnthropicBaseURL: anthropic, OpenAIBaseURL: openai, Listen: listen}
	return Config{Policy: doc.Policy, Proxy: proxy}, nil
}

func baseURL(raw, key string) (url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(raw, "?#") {
		return url.URL{}, fmt.Errorf("%w: %s must be an HTTP(S) base URL without credentials, query or fragment",
			ErrInvalidConfig, key)
	}
	if port := u.Port(); port != "" {
		n, portErr := strconv.ParseUint(port, 10, 16)
		if portErr != nil || n == 0 {
			return url.URL{}, fmt.Errorf("%w: %s port must be between 1 and 65535", ErrInvalidConfig, key)
		}
	}
	return *u, nil
}
