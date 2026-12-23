# igy

`igy` is an open-source Go CLI that keeps your own secrets (API keys, passwords) and personal data (email, phone, Korean RRN, card numbers, registered names) out of what AI coding assistants (Claude Code, Codex, omo) send to model providers and store in transcripts.

Saved values become placeholder tokens such as `⟦KEY:openai_test_7f3aQ⟧`. A token is resolved back to the real value only for local execution where policy allows, with visible `[igy]` notices. Saved secret values are encrypted locally in a SQLite vault (`$IGY_HOME/vault.db`), while vault metadata is stored in clear text, and setup backups (`$IGY_HOME/<harness>.igy-backup.json`) and hook receipts (`$IGY_HOME/hooks/`) are stored as separate local files. There is no hosted service or account (only a local proxy process).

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

## Configuration and policy

### Additional saved spellings

Only `igy add` and explicit `.env` import can register another spelling under an existing
handle. For example, `1-202-555-0175` and `1.202.555.0175` can share a PHONE handle.
The first value is still the one restored. Proxy, hook and ignore operations do **not**
save additional spellings. Seeing a variant masked once does not mean that variant is
registered for future prompts. Register each spelling you need to protect explicitly.

An addition needs a contiguous run of at least four letters or decimal digits that is
not an escape fragment. Digits alone, JSON literals with optional punctuation, escape
fragments such as `003c`, `u003c` and `x3c`, JSON member boundaries, and leading or
trailing quotes, backslashes, commas, colons, brackets or braces are not accepted.
An invalid addition returns an `[igy]` error. This does not restrict first saves.

**An additional spelling enables a stricter policy for the entire vault.** Simple literal
occurrences inside prose use the existing handle. Ambiguous matches, including ones
touching a JSON string delimiter or continuing a number, are refused. A caller-supplied
percent escape, Unicode escape, or string containing JSON (including a scalar) or JSON
Lines can block the whole request even when unrelated to the spelling. The proxy
also refuses `+` as a possible form space when a registered addition contains an ASCII space.
It returns HTTP 400 before forwarding or committing staged writes. This affects serialized
tool arguments too. Without additions, the normal catalog and saved-number path apply.

**Older vaults:** old alias rows have no registration provenance. igy upgrades a vault
only if all live reservations are verifiable original, lookup or original numeric forms.
Otherwise opening fails with `[igy] unverified legacy spelling`. No values are purged.
Keep the old vault and its recovery material. Initialize a separate `IGY_HOME` and
explicitly register your originals and supported spellings there. Do not overwrite the
old vault; handles in old transcripts will not resolve in a different vault.

### Proxy settings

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

Exit checks fail closed: unknown, malformed, deleted, or near-miss tokens are blocked, never fuzzy-restored. If an operation's text contains any credential indicator substring (such as `pass`, `secret`, `token`, `key`, `auth`, `bearer`), every placeholder in that operation gets the strictest policy with atomic refusal. Proxy masking matches saved values in raw text (including JSON-escaped encodings) without relying solely on JSON parsing.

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

- Real values sent to model providers.
- Real values stored in harness logs, memory, history, backups, and sync (within the per-harness limits above).
- Prompt-injected attempts to place keys into classified source-code file writes or external-send tool calls.

Does not protect against:

- Shell commands that write or transmit restored values: restoring a token inside an allowed shell command means the command can put the real value anywhere it writes (for example, redirecting it into a source file) or send it over the network; `igy` is not a command sandbox or egress filter.
- A compromised machine (the vault key is local).
- Terminal output or scrollback showing restored commands or raw tool output.
- Values shown in screenshots (no OCR masking in v1).
- Uses of a real value after it is legitimately written to `.env` and read by other programs.
- Input typed after `igy run` exits (buffered bytes are discarded; later input belongs to your shell).
- Passphrase-only vaults (no OS keyring): interactive commands prompt for the passphrase, but `igy proxy` and `igy run` cannot unlock them yet and fail with "master key unavailable"; use an OS keyring for those commands for now (tracked in issue #47).

Out of scope for v1: MCP vault listing, live provider validity checks, entropy/NER detection, and display-time token restore.

## Vault metadata and detection

- **Vault (`$IGY_HOME/vault.db`)**: SQLite in WAL mode. A random data key is wrapped by the master key (OS keyring, argon2id passphrase, or `IGY_MASTER_KEY`) and the recovery key. Real values are AES-256-GCM encrypted and indexed by keyed HMAC. Metadata columns (token, type, provider, evidence, label, timestamps, tombstone) are stored in clear text — never put a secret in `--label`.
- **Detection**: deterministic code only (no LLM). Uses a vendored curated subset of gitleaks rules (pinned revision, MIT notice) for API keys, format/checksum detectors for email, phone, Korean RRN (date and gender digit; check digit not required), and card numbers (Luhn), plus exact Aho-Corasick matching for user-registered values.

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
