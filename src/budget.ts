/** Engagement budget — hard caps on how much one campaign may spend.
 *
 *  A single MCP session can call tools hundreds of times. Without an odometer a
 *  loop (or a runaway agent) burns tokens/time/requests forever. This module
 *  tracks the three numbers that matter and is enforced by the tool wrapper:
 *    - max_tool_calls      number of tool calls executed (meta helpers exempt)
 *    - max_wallclock_sec   seconds since the budget started (engagement_start)
 *    - max_result_chars    a single tool result larger than this is refused
 *
 *  Defaults come from env: BLITZ_BUDGET_TOOL_CALLS / BLITZ_BUDGET_WALLCLOCK_SEC
 *  / BLITZ_BUDGET_RESULT_CHARS. 0 = unlimited. The `budget` tool can set/reset
 *  them at runtime.
 */

export interface BudgetLimits {
  max_tool_calls: number;
  max_wallclock_sec: number;
  max_result_chars: number;
}

export interface BudgetStatus {
  limits: BudgetLimits;
  used: { tool_calls: number; elapsed_sec: number };
  exceeded: string[];
  started_at: string;
}

/** Tools that never consume the tool-call budget (you must be able to inspect it). */
export const BUDGET_EXEMPT_TOOLS: ReadonlySet<string> = new Set([
  "budget",
  "journal",
  "coverage_signals",
  "tool_search",
  "tool_help",
]);

function envNumber(name: string): number {
  const n = Number(process.env[name] ?? "");
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function envLimits(): BudgetLimits {
  return {
    max_tool_calls: envNumber("BLITZ_BUDGET_TOOL_CALLS"),
    max_wallclock_sec: envNumber("BLITZ_BUDGET_WALLCLOCK_SEC"),
    max_result_chars: envNumber("BLITZ_BUDGET_RESULT_CHARS"),
  };
}

let limits: BudgetLimits = envLimits();
let startedAt = Date.now();
let toolCalls = 0;

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

/** Reset counters and restore the env defaults (also called by engagement_start). */
export function resetBudget(now: number = Date.now()): BudgetStatus {
  limits = envLimits();
  startedAt = now;
  toolCalls = 0;
  return budgetStatus(now);
}

/** Set (partial) limits; `reset: true` restarts the wall clock and the call count. */
export function setBudget(input: Partial<BudgetLimits> & { reset?: boolean }, now: number = Date.now()): BudgetStatus {
  const next: BudgetLimits = { ...limits };
  for (const key of ["max_tool_calls", "max_wallclock_sec", "max_result_chars"] as const) {
    const v = input[key];
    if (typeof v === "number" && Number.isFinite(v) && v >= 0) next[key] = Math.floor(v);
  }
  limits = next;
  if (input.reset) {
    startedAt = now;
    toolCalls = 0;
  }
  return budgetStatus(now);
}

export function budgetStatus(now: number = Date.now()): BudgetStatus {
  const elapsed = Math.max(0, (now - startedAt) / 1000);
  const exceeded: string[] = [];
  if (limits.max_tool_calls > 0 && toolCalls >= limits.max_tool_calls) exceeded.push("max_tool_calls");
  if (limits.max_wallclock_sec > 0 && elapsed >= limits.max_wallclock_sec) exceeded.push("max_wallclock_sec");
  return {
    limits: { ...limits },
    used: { tool_calls: toolCalls, elapsed_sec: round1(elapsed) },
    exceeded,
    started_at: new Date(startedAt).toISOString(),
  };
}

export interface BudgetVerdict {
  ok: boolean;
  code?: string;
  detail?: string;
}

/**
 * Check the budget and charge one call. Meta helpers (budget, journal,
 * coverage_signals, tool_search, tool_help) are exempt from the call count but
 * still subject to the wall clock.
 */
export function chargeBudgetCall(toolName: string, now: number = Date.now()): BudgetVerdict {
  const elapsed = Math.max(0, (now - startedAt) / 1000);
  if (limits.max_wallclock_sec > 0 && elapsed >= limits.max_wallclock_sec) {
    return {
      ok: false,
      code: "BUDGET_EXCEEDED",
      detail: `wall clock ${round1(elapsed)}s >= max_wallclock_sec ${limits.max_wallclock_sec}s`,
    };
  }
  const exempt = BUDGET_EXEMPT_TOOLS.has(toolName);
  if (!exempt && limits.max_tool_calls > 0 && toolCalls >= limits.max_tool_calls) {
    return {
      ok: false,
      code: "BUDGET_EXCEEDED",
      detail: `tool calls ${toolCalls} >= max_tool_calls ${limits.max_tool_calls}`,
    };
  }
  if (!exempt) toolCalls += 1;
  return { ok: true };
}

/** Is a single tool result over the per-result char cap? */
export function budgetResultTooLarge(chars: number): boolean {
  return limits.max_result_chars > 0 && chars > limits.max_result_chars;
}

export function budgetResultLimit(): number {
  return limits.max_result_chars;
}

/** Test helper — read the raw counter without recomputing status. */
export function budgetUsedCallCount(): number {
  return toolCalls;
}
