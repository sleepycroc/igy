// Installed by igy setup. Only the input of the executing Bash call is mutated.
import { execFileSync } from "node:child_process";

const proxy = "IGY_PROXY";
const failure = "[igy] blocked: hook failed. Check igy on PATH and vault access.";

function hook(event, ctx) {
  try {
    const input = JSON.stringify({ sessionId: ctx.sessionManager.getSessionId(), event });
    const raw = execFileSync("igy", ["hook", "omo", event.type], {
      input, encoding: "utf8", maxBuffer: 32 << 20, timeout: 15000,
      killSignal: "SIGKILL", stdio: ["pipe", "pipe", "ignore"],
    });
    return JSON.parse(raw);
  } catch (error) {
    // Child errors may carry the complete execution input. Never print them.
    if (error instanceof Error) return null;
    throw error;
  }
}

function notify(ctx, message) {
  if (!message) return;
  if (ctx.hasUI) ctx.ui.notify(message, "info");
  else process.stderr.write(message + "\n");
}

export default function register(pi) {
  // Keep only the latest masked prompt and notice, never a restored command.
  let pending;
  pi.on("input", (event, ctx) => {
    pending = undefined;
    const reply = hook({ type: event.type, text: event.text }, ctx);
    if (reply?.action !== "transform" || typeof reply.text !== "string" ||
        typeof reply.context !== "string") {
      notify(ctx, failure);
      return { action: "handled" };
    }
    pending = { session: ctx.sessionManager.getSessionId(), text: reply.text, context: reply.context };
    return { action: "transform", text: reply.text };
  });

  pi.on("before_agent_start", (event, ctx) => {
    const last = pending;
    pending = undefined;
    const reply = hook({ type: event.type, prompt: event.prompt }, ctx);
    const matching = last?.session === ctx.sessionManager.getSessionId() && last.text === event.prompt;
    const context = typeof reply?.context === "string" ? reply.context : failure;
    const content = [matching && last.context, context].filter(Boolean).join("\n");
    if (content) return { message: { customType: "igy", content, display: true } };
  });

  pi.on("before_provider_headers", (event, ctx) => {
    const url = (event.model ?? ctx.model)?.baseUrl;
    if (url !== proxy && url !== proxy + "/v1") return;
    // Do not pass provider credentials to a hook or session IDs to remote endpoints.
    const reply = hook({ type: event.type, headers: {} }, ctx);
    const id = reply?.["x-igy-session"];
    if (typeof id === "string" && id === ctx.sessionManager.getSessionId()) {
      event.headers["x-igy-session"] = id;
    }
  });

  pi.on("tool_call", (event, ctx) => {
    const reply = hook(event, ctx);
    if (reply?.block === false) {
      if (reply.command === undefined) return;
      if (event.toolName === "bash" && typeof reply.command === "string") {
        event.input.command = reply.command;
        return;
      }
    }
    const reason = reply?.block === true && typeof reply.reason === "string" ? reply.reason : failure;
    notify(ctx, reason);
    return { block: true, reason };
  });

  pi.on("tool_result", (event, ctx) => {
    const { type, toolName, toolCallId, content } = event;
    const reply = hook({ type, toolName, toolCallId, content }, ctx);
    if (!Array.isArray(reply?.content) || typeof reply.user !== "string") {
      notify(ctx, failure);
      return { content: [{ type: "text", text: failure }], isError: true };
    }
    notify(ctx, reply.user);
    return { content: reply.content, isError: reply.isError === true || event.isError };
  });
}
