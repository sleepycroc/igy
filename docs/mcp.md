# Read-only MCP listing

`igy mcp` is a small [Model Context Protocol](https://modelcontextprotocol.io) server that lets an assistant look up which igy tokens exist.
Use the assistant's own memory first. The MCP server is the fallback for when memory has no entry for a value, or has an outdated one.

## What it offers

One tool, `list_tokens`, takes no arguments. It returns every token in the vault, including deleted ones, with public metadata only:

| Field | Meaning |
|---|---|
| `token` | The placeholder, for example `⟦KEY:openai_test_7f3aQ⟧` |
| `type` | `KEY`, `PW`, `PHONE`, `EMAIL`, `RRN`, `CARD`, or `NAME` |
| `provider` | Detected provider, for example `openai` (may be empty) |
| `label` | The label given at `igy add --label` |
| `state` | `live` or `deleted` |
| `created` | When the token was created |
| `last_user_input` / `last_ai_output` | When igy last saw the token in user input or AI output (omitted if never) |
| `deleted_at` | When the token was deleted (omitted for live tokens) |

Example result for a fake vault:

```json
{"tokens":[{"token":"⟦KEY:openai_test_7f3aQ⟧","type":"KEY","provider":"openai","label":"openai test","state":"live","created":"2026-12-28T10:00:00Z","last_user_input":"2026-12-28T10:05:00Z"}]}
```

## Security properties

- **No values.** The server reads only the vault's clear-text metadata columns, over a read-only connection. It never unlocks the vault or loads the master key, so it has no means to decrypt a value. This also means it works with passphrase-only vaults.
- **Read only.** There is no create, edit, or delete. Deletion stays on the CLI (`igy delete`), which asks a human to confirm.
- **No search.** The assistant picks from the full list itself (decision 11).
- **Local only.** The server speaks MCP over stdio, the stdin and stdout pipes of the process the assistant starts. It opens no network listener or socket.
- **Nothing echoed.** Errors use fixed messages and never repeat request text, so prompt text sent as arguments cannot be reflected back. A request with arguments is refused.
- **Labels are public.** Anyone who can call the tool sees every label, and so learns which services you hold keys for. Never put a secret in `--label`.

## Attach it to an assistant

`igy` must be on `PATH`, and the server needs the same `IGY_HOME` as your other igy commands. Set `IGY_HOME` explicitly if you use a non-default home. These commands change the assistant's own configuration, outside `IGY_HOME`.

### Claude Code

```sh
claude mcp add --scope user igy -e IGY_HOME="$IGY_HOME" -- igy mcp
claude mcp list            # igy: igy mcp - ✔ Connected
```

The tool appears as `mcp__igy__list_tokens`. Remove it with `claude mcp remove --scope user igy`.

### Codex

```sh
codex mcp add igy --env IGY_HOME="$IGY_HOME" -- igy mcp
codex mcp list
```

This writes the following to `~/.codex/config.toml`, which you can also edit by hand:

```toml
[mcp_servers.igy]
command = "igy"
args = ["mcp"]

[mcp_servers.igy.env]
IGY_HOME = "/path/to/igy/home"
```

Remove it with `codex mcp remove igy`.

### omo

Add the server to `mcp.json` in omo's agent directory for every project, or to `.omo/mcp.json` in a trusted project.
The agent directory is `~/.omo/agent` by default; `omo config agent-dir --json` prints the one in use (it can be per account).


```json
{
  "mcpServers": {
    "igy": {
      "command": "igy",
      "args": ["mcp"],
      "env": { "IGY_HOME": "/path/to/igy/home" }
    }
  }
}
```

omo starts servers with only `HOME`, `PATH`, and a few other variables, so pass `IGY_HOME` through `env` whenever it is not the default. Run `/mcp status` in a session to confirm the connection. To try it once without trusting a project permanently, run `omo --approve` in a directory whose `.omo/mcp.json` holds the entry above.

## Try it without an assistant

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tokens"}}' | igy mcp
```
