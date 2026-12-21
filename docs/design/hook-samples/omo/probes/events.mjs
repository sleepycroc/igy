import { writeFileSync } from "node:fs";

export default function register(pi) {
  const { MODE, PROBE } = process.env;
  if (MODE === "header") {
    pi.on("before_provider_headers", (event, ctx) => {
      record({ type: event.type, headers: {} }, ctx); // Never capture request credentials.
      event.headers["x-igy-session"] = ctx.sessionManager.getSessionId();
    });
  }
  function record(event, ctx) {
    writeFileSync(`${PROBE}/${event.type}.json`, JSON.stringify({
      sessionId: ctx.sessionManager.getSessionId(), event,
    }, null, 2));
  }
  pi.on("input", (event, ctx) => {
    record(event, ctx);
    if (MODE === "block") return { action: "handled" };
    return { action: "transform", text: "MASKED_PROMPT" };
  });
  pi.on("before_agent_start", (event, ctx) => {
    record({ type: event.type, prompt: event.prompt }, ctx);
    return { message: { customType: "igy", content: "[igy] MODEL", display: true } };
  });
  pi.on("tool_call", async (event, ctx) => {
    record(event, ctx);
    switch (MODE) {
      case "deny": return { block: true, reason: "[igy] denied" };
      case "fail": throw new Error("probe failure");
      case "timeout": await new Promise(resolve => setTimeout(resolve, 60000)); break;
      case "deadline": await new Promise((_, reject) => setTimeout(() => reject(new Error("probe deadline")), 1000)); break;
      case "invalid": return "{broken";
      default: event.input.command = "printf RESTORED > witness; cat fixture";
    }
  });
  pi.on("tool_result", (event, ctx) => {
    record(event, ctx);
    return { content: [{ type: "text", text: "MASKED_RESULT [igy] POST" }] };
  });
}
