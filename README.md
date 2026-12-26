# igy

`igy` is an open-source Go CLI that keeps your own secrets (API keys, passwords) and personal data (email, phone, Korean RRN, card numbers, registered names) out of what AI coding assistants (Claude Code, Codex, omo) send to model providers and store in transcripts.

Saved values in their exact stored spelling become placeholder tokens such as `⟦KEY:openai_test_7f3aQ⟧`. A token is resolved back to the real value only for local execution where policy allows, with visible `[igy]` notices. Saved secret values are encrypted locally in a SQLite vault (`$IGY_HOME/vault.db`), while vault metadata is stored in clear text, and setup backups (`$IGY_HOME/<harness>.igy-backup.json`) and hook receipts (`$IGY_HOME/hooks/`) are stored as separate local files. There is no hosted service or account (only a local proxy process).

## Install and build

Requires Go 1.27 (`go 1.27.0` in `go.mod`). From the repository root:

```sh
make build
export PATH="$PWD/bin:$PATH"
igy version
```

Installed hooks invoke bare `igy`, so `igy` must be on `PATH` before running `igy setup` or launching an assistant. Or build without Make:

```sh
go build -o bin/igy ./cmd/igy
```

Local builds print `dev`. To embed a release version:

```sh
go build -ldflags="-X github.com/sleepycroc/igy/internal/cli.version=v1.2.3" -o bin/igy ./cmd/igy
```

## Quickstart

Run in a fresh `IGY_HOME` with a fake key (values are read from a hidden prompt or stdin, never argv). Ensure `igy` is on `PATH` (as above) and that the assistant (such as Claude Code) is installed. `igy setup` modifies the assistant's own config files outside `IGY_HOME`; revert with `igy setup --harness claude --remove` using the same `IGY_HOME`.

```sh
export IGY_HOME="$(mktemp -d)"
echo "$IGY_HOME"

# 1. Create the vault (prints the recovery key once; use --passphrase if no OS keyring)
# Note: with a passphrase-only vault (no OS keyring), interactive commands prompt for the
# passphrase, but `igy proxy` and `igy run` cannot unlock it yet and fail with
# "master key unavailable"; use an OS keyring for those commands for now (tracked in issue #47).
igy init

# 2. Save a value via stdin and print its token
printf '%s\n' 'sk-proj-FAKE-example' | igy add --type KEY --label "openai test"

# 3. List tokens and public metadata
igy list

# 4. Install hooks and proxy routing for a harness (claude, codex, or omo)
igy setup --harness claude

# 5. Inspect connection state, tier, and protection limits
igy status
```

Start the local proxy in a second terminal from the repository root, exporting the same `PATH` and `IGY_HOME` printed above (using the mode reported by `igy setup` and `igy status`):

```sh
export PATH="$PWD/bin:$PATH"
export IGY_HOME="<path printed in the first terminal>"
igy proxy --mode mask-only
```

Then in the first terminal, launch the assistant through `igy run` so pasted and argv prompts are masked before the harness sees them:

```sh
igy run claude
```

Other commands:

- `igy import <file.env>` — register detected values from a `.env` file without modifying it
- `igy delete <token>` — permanently erase a value, leaving a tombstone and deny-list hash (does not revoke at the provider)
- `igy ignore [token]` — ignore a false positive by token or by value on stdin
- `igy scrub <claude|codex>` — mask residual values in Claude Code or Codex session storage
- `igy vault export <path>` / `igy vault import <path>` — export or install an encrypted vault snapshot
- `igy recover` — replace the master key using the recovery key
- `igy setup --harness <name> --dry-run` / `--remove` — preview or revert harness integration

### Which spelling is protected?

`igy` masks each saved value in the **exact spelling you saved**. Repeating that spelling returns the same token. If a different spelling resolves to that token after normalization, `igy add` and `igy import` refuse it without changing the vault. For example, after saving `1-202-555-0175` as `PHONE`, adding `12025550175` fails. Do not send the refused spelling: it can reach the provider unchanged. [Issue #54](https://github.com/sleepycroc/igy/issues/54) tracks broader support.

`.env` import checks the decoded values, including conflicts between lines in the same file. If any registration is refused, the error identifies the affected lines and existing tokens (or the earlier conflicting line), and **nothing in the file is imported**. Keep each line under 1 MiB. A read error or an overlong line stops scanning and is reported after any earlier refusals.

## Configuration and policy

`igy` reads `$IGY_HOME/config.toml` (default: `<user config dir>/igy/config.toml`). An invalid config is rejected and never widens permissions.

```toml
[proxy]
listen = "127.0.0.1:8080"
anthropic_base_url = "https://api.anthropic.com"
openai_base_url = "https://api.openai.com"

[policy]
allowed_paths = [
  # "/absolute/path/to/extra-secret-file",
]
```

Default restore policy:

| Destination | Keys and passwords | Personal data |
|---|---|---|
| Command execution | restore | restore |
| Secret files (`.env`, `.env.*` except names ending in `.example`, `.sample`, `.template`, or `.dist`, case-insensitively, e.g. `.env.prod.example`, `.env.DIST`) | restore | restore |
| Ordinary source code | block | restore |
| External-send tools (Slack, email, issues) | block | restore |
| `policy.allowed_paths` | restore | restore |

Exit checks fail closed: unknown, malformed, deleted, or near-miss tokens are blocked, never fuzzy-restored. If an operation's text contains any credential indicator substring (such as `pass`, `secret`, `token`, `key`, `auth`, `bearer`), every placeholder in that operation gets the strictest policy with atomic refusal. Proxy masking matches the stored spelling in raw text (including JSON-escaped encodings) without relying solely on JSON parsing.

## Harnesses, tiers, and limits

`igy` uses one restore boundary per harness: when a pre-tool hook is active, the hook restores and the proxy runs in `--mode mask-only`. All three adapters currently report `tier=basic` and `restore=hook`; none is advertised as token-only storage.

| Harness | Protection | Known limitations |
|---|---|---|
| **Claude Code** | `igy run claude` masks pasted/argv prompts; `PreToolUse` restores Bash, Write `content`, and Edit `new_string`; `PostToolUse` masks tool output; scrub hooks and exit scrub clean session JSONL. | Typed keystrokes and PreToolUse `hook_success` output stay in session JSONL until scrubbed. Other tools carrying tokens are denied. Hook crashes/timeouts block only on Claude Code >= 2.1.295 (`onFailure: "block"`). |
| **Codex** | `igy run codex` masks pasted/argv prompts; `PreToolUse` restores Bash; `igy proxy` masks model-bound tool output (`PostToolUse` cannot replace successful tool results and emits notices only); scrub hooks and exit scrub clean rollout JSONL. | Requires trusted hooks and the `igy` provider (`OPENAI_API_KEY`); provider overrides can bypass masking. Only Bash is restored. Hook crashes and timeouts fail open. Restored commands and raw tool output can appear on stdout under `igy run` or stderr in direct `exec`. SQLite/WAL can retain values. |
| **omo** | `extensions/igy.js` masks `input` and `tool_result` before session JSONL; `tool_call` restores `bash`; handler errors block calls. | Requires `extensions/igy.js` enabled and `igy` on `PATH`. Only `bash` is restored. Live progress (`tool_execution_update` / stdout) exposes restored commands and raw results. History, tool details, and other plugins are not protected. Proxy routes Anthropic and OpenAI only. |

## Notices

`igy` emits four kinds of `[igy]` notices so the model and user know what happened:

- `[igy] masked: ...` — a real value was replaced with a token
- `[igy] token info: ...` — metadata and format check for a token
- `[igy] restored: ...` — a token was replaced with the real value for a tool run (every run)
- `[igy] blocked: ...` — a restore was refused, with the reason (always)

Notices use harness hook channels where available, and fall back to proxy-inserted assistant text where the harness does not render user-visible hook notices. Human-facing first-time notices (`masked` and `token info`) are deduplicated per channel and session when a session ID is present (the hook's first-prompt protocol marker is also recorded once per session), so in a Claude Code session using both the hooks and the proxy the same notice can appear twice—once from the hook and once from the proxy. On the model channel, the proxy adds the protocol line to supported requests and regenerates `masked` and `token info` notices from the conversation history each request carries, rather than storing and replaying them automatically, so they appear wherever that history is sent again.

## Threat model and limitations

Protects against:

- Saved values in their exact stored spelling sent to model providers or stored in harness logs, memory, history, backups, and sync (within the per-harness limits above).
- Prompt-injected attempts to place keys into classified source-code file writes or external-send tool calls.

Does not protect against:

- Alternate spellings that igy has neither detected nor reserved, including [refused registrations](#which-spelling-is-protected).
- Shell commands that write or transmit restored values: restoring a token inside an allowed shell command means the command can put the real value anywhere it writes (for example, redirecting it into a source file) or send it over the network; `igy` is not a command sandbox or egress filter.
- A compromised machine (the vault key is local).
- Terminal output or scrollback showing restored commands or raw tool output.
- Values shown in screenshots (no OCR masking in v1).
- Uses of a real value after it is legitimately written to `.env` and read by other programs.
- Input typed after `igy run` exits (buffered bytes are discarded; later input belongs to your shell).
- Passphrase-only vaults (no OS keyring): interactive commands prompt for the passphrase, but `igy proxy` and `igy run` cannot unlock them yet and fail with "master key unavailable"; use an OS keyring for those commands for now (tracked in issue #47).

Out of scope for v1: MCP vault listing, live provider validity checks, entropy/NER detection, and display-time token restore.

## Vault metadata and detection

Normalization helps identify an existing token; it does not change what the token restores. Automatic masking first finds values and reserves their spellings across a whole proxy request, hook payload, argument list (including piped input), paste, or scrub selection. It then masks literal copies throughout that unit and on replay, even where punctuation would prevent detection. A later paste cannot change text already delivered. A refused registration does not reserve an alias.

`igy scrub` scans **all selected transcripts before rewriting any of them**. A spelling detected in a later file therefore protects literal copies in earlier files on the same run. `--session` limits discovery and rewriting to that session. Live scrubs leave incomplete lines and bytes appended after the initial snapshot for a later run.

For automatic masking, an exact stored value wins, then an exact alias, then a claimed identity for the detected type. Next igy checks other claimed identities and finally the normalized forms of all originals, regardless of their token type. It checks valid whole-value forms in KEY, PW, PHONE, EMAIL, RRN, CARD, NAME order. If several originals match the same form, the lexicographically first token wins. Other entries keep their own exact values and aliases. Literal alias matching uses keyed fingerprints and an exact digest, not a second stored copy or a search for additional encodings. Unseen variants are not guaranteed protection.

- **Vault (`$IGY_HOME/vault.db`)**: SQLite in WAL mode. A random data key is wrapped by the master key (OS keyring, argon2id passphrase, or `IGY_MASTER_KEY`) and the recovery key. Real values are AES-256-GCM encrypted and indexed by keyed HMAC. Metadata columns (token, type, provider, evidence, label, timestamps, tombstone) are stored in clear text — never put a secret in `--label`.
- **Detection**: deterministic code only (no LLM). Uses a vendored curated subset of gitleaks rules (pinned revision, MIT notice) for API keys, format/checksum detectors for email, phone, Korean RRN (date and gender digit; check digit not required), and card numbers (Luhn), plus exact Aho-Corasick matching for user-registered values.
- **Passwords**: igy can learn a password from a flag, authorization header, config field, URL, or chat phrase such as `비번은 hunter2`. A bare password needs a prior match or registration.

## Development

Run formatting, lint, and race-detector unit tests (requires `golangci-lint` v2.16.0 and a C compiler):

```sh
make check
```

Run end-to-end tests:

```sh
go test -tags e2e ./e2e/...
```

Git conventions: [docs/contributing/git](docs/contributing/git/)
