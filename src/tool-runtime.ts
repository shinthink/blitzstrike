/** Tool runtime — the single wrapper every Blitz MCP tool goes through.
 *
 *  Responsibilities (one place, deterministic):
 *    1. register the tool's metadata for tool_search / tool_help
 *    2. BLITZ_COMPACT_TOOLS=1 -> register a one-line description
 *    3. count the call on the coverage campaign (noteCommand)
 *    4. enforce the engagement budget (budget.ts)
 *    5. journal-gate actionful tools (action-journal.ts) — duplicate/unknown
 *       identical calls are blocked before the handler runs
 *    6. post-call: result-size cap + journal completion (timeout => UNKNOWN)
 */
import { noteCommand } from "./coverage-signals.js";
import { compactOneLiner, registerToolMeta, stripZodDescriptions } from "./tool-catalog.js";
import { budgetResultLimit, budgetResultTooLarge, chargeBudgetCall } from "./budget.js";
import { journalBegin, journalCheck, journalComplete, journalUnknown } from "./action-journal.js";

/** Is compact tool-description mode on? (BLITZ_COMPACT_TOOLS=1|true|yes) */
export function compactModeEnabled(): boolean {
  const v = (process.env.BLITZ_COMPACT_TOOLS ?? "").toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

function resultText(res: unknown): string {
  try {
    const content = (res as { content?: Array<{ text?: string }> })?.content;
    if (Array.isArray(content)) return content.map((c) => (typeof c?.text === "string" ? c.text : "")).join("\n");
  } catch {
    /* fall through */
  }
  return "";
}

function blockedResult(code: string, extra: Record<string, unknown>): Record<string, unknown> {
  return {
    content: [{ type: "text", text: JSON.stringify({ ok: false, blocked: true, code, ...extra }) }],
    isError: true,
  };
}

/**
 * Timeout/abort tokens — deliberately NOT the bare word "timeout", which
 * appears legitimately in page text, field names (timeout_ms) and configs.
 */
const UNCERTAIN_RE = /(timed?\s*out|TimeoutError|AbortError|ETIMEDOUT|ESOCKETTIMEDOUT|socket hang up|timeout \d+ms exceeded)/i;

const ERROR_KEYS = new Set(["error", "error_message", "reason", "message", "detail", "advice", "note"]);

/**
 * Decide whether a tool result leaves the action's outcome uncertain.
 * For JSON results only error-ish fields are trusted — body previews and page
 * content can legitimately contain "timed out" / "timeout". Non-JSON falls
 * back to a bounded whole-text scan.
 */
export function resultOutcome(text: string): "uncertain" | "consumed" {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  if (!parsed || typeof parsed !== "object") {
    return UNCERTAIN_RE.test(text.slice(0, 20_000)) ? "uncertain" : "consumed";
  }
  const signals: string[] = [];
  const collect = (node: unknown, depth: number): void => {
    if (depth > 3 || !node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const x of node.slice(0, 50)) collect(x, depth + 1);
      return;
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === "string" && ERROR_KEYS.has(k)) signals.push(v);
      else if (v && typeof v === "object") collect(v, depth + 1);
    }
  };
  collect(parsed, 0);
  return signals.some((s) => UNCERTAIN_RE.test(s)) ? "uncertain" : "consumed";
}

/** Wrap a server's registerTool with catalog + budget + journal + coverage. */
export function instrumentServer(server: unknown): void {
  const srv = server as {
    registerTool: (name: string, config: unknown, cb: (...args: unknown[]) => unknown) => unknown;
  };
  const original = srv.registerTool.bind(server);
  srv.registerTool = (name: string, config: unknown, cb: (...args: unknown[]) => unknown) => {
    const meta = registerToolMeta(name, config);
    const cfg =
      compactModeEnabled() && config && typeof config === "object"
        ? {
            ...(config as Record<string, unknown>),
            description: compactOneLiner(meta),
            ...(config as Record<string, unknown>).inputSchema
              ? { inputSchema: stripZodDescriptions((config as Record<string, unknown>).inputSchema) }
              : {},
          }
        : config;
    return original(name, cfg, async (...args: unknown[]) => {
      noteCommand();
      const input = (args[0] ?? {}) as Record<string, unknown>;
      const budget = chargeBudgetCall(name);
      if (!budget.ok) {
        return blockedResult("BUDGET_EXCEEDED", { detail: budget.detail });
      }
      const actionful = meta.actionful;
      if (actionful) {
        const verdict = journalCheck(name, input);
        if (verdict.blocked) {
          return blockedResult(verdict.code ?? "DUPLICATE_ACTION", {
            journal_key: verdict.key,
            tool: name,
            previous: verdict.entry
              ? {
                  state: verdict.entry.state,
                  at: verdict.entry.at,
                  result_chars: verdict.entry.result_chars,
                  result_digest: verdict.entry.result_digest,
                  preview: verdict.entry.preview,
                  note: verdict.entry.note,
                }
              : undefined,
            message:
              verdict.code === "ACTION_OUTCOME_UNKNOWN"
                ? "an earlier identical call has an UNKNOWN outcome — verify the target state, then journal(action='clear', key=...) to allow a deliberate retry"
                : "an identical action already ran inside the journal window — reuse its result, or journal(action='clear', key=...) for a deliberate retry",
          });
        }
        journalBegin(name, input);
      }
      let res: unknown;
      try {
        res = await cb(...args);
      } catch (err) {
        if (actionful) journalUnknown(name, input, `threw: ${String((err as Error)?.message ?? err)}`);
        throw err;
      }
      const text = resultText(res);
      if (budgetResultTooLarge(text.length)) {
        if (actionful) journalComplete(name, input, text);
        return blockedResult("BUDGET_RESULT_TOO_LARGE", {
          chars: text.length,
          limit: budgetResultLimit(),
          hint: "raise the limit with budget(action='set', max_result_chars=...)",
        });
      }
      if (actionful) {
        if (resultOutcome(text) === "uncertain") journalUnknown(name, input, "timeout/abort signal in result");
        else journalComplete(name, input, text);
      }
      return res;
    });
  };
}
