// Run only in a trusted checkout with fake inputs. See ../hook-capabilities.md.
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [app, mode] = process.argv.slice(2);
if (!["claude", "codex", "omo"].includes(app) ||
    !["rewrite", "deny", "fail", "timeout", "invalid", "block", "feedback", "object", "quiet", "notice", "json", "deadline", "header"].includes(mode)) {
  throw new RangeError("expected harness and probe mode");
}
const root = mkdtempSync(join(tmpdir(), `${app}-${mode}-`));
console.log(root);
const cwd = join(root, "project");
const config = join(root, "config");
mkdirSync(cwd);
mkdirSync(config);
const prompt = "probe  010-0000-0000";
const command = "printf TOKEN > witness; cat fixture";
writeFileSync(join(cwd, "fixture"), "RAW_RESULT");
const json = JSON.stringify;
const save = (name, data) => writeFileSync(join(root, name), json(data, null, 2));

function messages(body, first) {
  const block = first
    ? { type: "tool_use", id: "toolu_probe", name: app === "omo" ? "bash" : "Bash", input: {} }
    : { type: "text", text: "" };
  const delta = first
    ? { type: "input_json_delta", partial_json: json({ command }) }
    : { type: "text_delta", text: "DONE" };
  return [
    { type: "message_start", message: {
      id: "msg_probe", type: "message", role: "assistant", content: [],
      model: body.model, usage: { input_tokens: 10, output_tokens: 0 },
    } },
    { type: "content_block_start", index: 0, content_block: block },
    { type: "content_block_delta", index: 0, delta },
    { type: "content_block_stop", index: 0 },
    { type: "message_delta", delta: { stop_reason: first ? "tool_use" : "end_turn" }, usage: { output_tokens: 5 } },
    { type: "message_stop" },
  ];
}

function responses(first) {
  const item = first
    ? { type: "function_call", id: "fc_probe", call_id: "call_probe", name: "exec_command", arguments: json({ cmd: command }) }
    : { type: "message", id: "msg_probe", role: "assistant", content: [{ type: "output_text", text: "DONE" }] };
  return [
    { type: "response.created", response: { id: "resp_probe", output: [] } },
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response: { id: "resp_probe", status: "completed", output: [item] } },
  ];
}

let count = 0;
const server = Bun.serve({
  hostname: "127.0.0.1", port: 0,
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (!/\/(messages|responses)$/.test(path)) return new Response(null, { status: 404 });
    const body = await req.json();
    const headers = Object.fromEntries([...req.headers].filter(([k]) => /session|thread|conversation|turn|request-id/.test(k)));
    const input = body.messages ?? body.input;
    const ids = Object.keys(body).filter(k => /session|thread|conversation|turn|cache|metadata/.test(k));
    save(`http-${++count}.json`, { path, headers, ...Object.fromEntries(ids.map(k => [k, body[k]])), input, tools: body.tools?.map(t => t.name) });
    const first = count === 1;
    const events = app === "codex" ? responses(first) : messages(body, first);
    const stream = events.map(e => `event: ${e.type}\ndata: ${json(e)}\n\n`).join("");
    return new Response(stream, { headers: { "Content-Type": "text/event-stream" } });
  },
});
const base = `http://127.0.0.1:${server.port}`;
const env = { HOME: root, TMPDIR: root, PATH: process.env.PATH, SHELL: "/bin/bash", LANG: "en_US.UTF-8", PROBE: root, MODE: mode };
const hooks = {};
for (const event of ["UserPromptSubmit", "PreToolUse", "PostToolUse"]) {
  hooks[event] = [{ hooks: [{ type: "command", command: 'sh "$PROBE_SCRIPT"', timeout: 2 }] }];
}
env.PROBE_SCRIPT = join(import.meta.dir, "probe.sh");
function args() {
  switch (app) {
    case "claude":
      save("settings.json", { hooks });
      Object.assign(env, { CLAUDE_CONFIG_DIR: config, ANTHROPIC_API_KEY: "FAKE", ANTHROPIC_BASE_URL: base, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" });
      return ["claude", "-p", "--model", "haiku", "--settings", join(root, "settings.json"), "--allowedTools", "Bash", "--verbose", "--output-format", "stream-json", ...(["notice", "quiet"].includes(mode) ? [] : ["--include-hook-events"]), prompt];
    case "codex":
      save("config/hooks.json", { hooks });
      env.CODEX_HOME = config;
      writeFileSync(join(config, "config.toml"), `model_provider="probe"
model="gpt-5.4"
[model_providers.probe]
name="Probe"
base_url="${base}/v1"
wire_api="responses"
`);
      return ["codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust", "-s", "workspace-write", ...(mode === "json" ? ["--json"] : []), prompt];
    case "omo":
      Object.assign(env, { OMO_CODING_AGENT_DIR: config, PI_CODING_AGENT_DIR: config, PI_OFFLINE: "1" });
      save("config/models.json", { providers: { probe: { baseUrl: base, api: "anthropic-messages", apiKey: "FAKE", models: [{ id: "probe" }] } } });
      return ["omo", "-p", "--mode", "json", "--no-extensions", "-e", join(import.meta.dir, "omo/probes/events.mjs"), "--tools", "bash", "--model", "probe/probe", prompt];
    default:
      throw new RangeError("expected claude, codex or omo");
  }
}
try {
  const child = Bun.spawn(args(), { cwd, env, stdin: "ignore", stdout: Bun.file(join(root, "out")), stderr: Bun.file(join(root, "err")), timeout: 30000, killSignal: "SIGKILL" });
  console.log(app, mode, await child.exited, child.signalCode, count, "requests");
} finally {
  server.stop(true);
}
