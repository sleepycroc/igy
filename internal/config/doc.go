// Package config loads config.toml from $IGY_HOME (default: os.UserConfigDir()/igy).
// New home directories are private (0700). The vault lives beside config.toml as vault.db.
//
// Example config.toml:
//
//	[policy]
//	allowed_paths = ["/srv/app/private/settings.json"]
//
//	[proxy]
//	listen = "127.0.0.1:8080"
//	anthropic_base_url = "https://api.anthropic.com"
//	openai_base_url = "https://api.openai.com"
//
// All fields are optional. The proxy values shown are the defaults; listen must
// be a loopback IP and port. Base URLs may include a path prefix but not user
// information, a query, or a fragment. Allowed paths default to none; entries
// must be absolute and are cleaned lexically, not expanded as shell patterns.
// These are the only explicit path exceptions beyond the built-in .env and
// .env.* secret files. Unknown keys, invalid values, and read errors other than
// a missing file stop loading; callers never receive a partial policy.
package config
