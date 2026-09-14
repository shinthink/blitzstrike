/** Action journal — the "do not double-tap" guard for state-changing tools.
 *
 *  The doctrine rule `never_replay_actionful` says: never replay an action that
 *  already executed. This module turns that rule into a deterministic check:
 *    - key = sha256(tool + canonical args)
 *    - when an actionful tool completes: journal[CONSUMED] (result digest + preview)
 *    - when its result smells like a timeout / abort: journal[UNKNOWN]
 *    - a second identical call inside the window is BLOCKED with
 *      DUPLICATE_ACTION / ACTION_OUTCOME_UNKNOWN and the previous record, unless
 *      the agent deliberately clears that key via the `journal` tool.
 *
 *  Opt-in with BLITZ_JOURNAL=1 (default off, like 2.4.200). Window is BLITZ_JOURNAL_TTL_SEC (default 120s).
 *  Persisted as JSONL under $BLITZSTRIKE_HOME/action-journal.jsonl so a server
 *  restart during an engagement does not forget.
 */
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export type JournalState = "CONSUMED" | "UNKNOWN";

export interface JournalEntry {
  key: string;
  tool: string;
  state: JournalState;
  at: string;
  args_digest: string;
  result_chars?: number;
  result_digest?: string;
  preview?: string;
  note?: string;
}

export interface JournalVerdict {
  blocked: boolean;
  code?: string;
  key: string;
  entry?: JournalEntry;
}

const DEFAULT_TTL_SEC = 120;
const MAX_ENTRIES = 500;

let entries: Map<string, JournalEntry> | null = null;
let loadedFrom = "";
const inFlight = new Set<string>();

function journalEnabled(): boolean {
  const v = (process.env.BLITZ_JOURNAL ?? "").toLowerCase();
  // Opt-in: v2.4.200 behaviour has no duplicate-action gate; set BLITZ_JOURNAL=1
  // to enable it (a repeated state-changing call then returns DUPLICATE_ACTION).
  return v === "1" || v === "true" || v === "on" || v === "yes";
}

function journalTtlMs(): number {
  const n = Number(process.env.BLITZ_JOURNAL_TTL_SEC ?? "");
  return Number.isFinite(n) && n > 0 ? n * 1000 : DEFAULT_TTL_SEC * 1000;
}

export function journalPath(): string {
  const home = process.env.BLITZSTRIKE_HOME ?? join(homedir(), ".blitzstrike");
  return join(home, "action-journal.jsonl");
}

function ensureLoaded(): Map<string, JournalEntry> {
  const path = journalPath();
  if (entries && loadedFrom === path) return entries;
  entries = new Map();
  loadedFrom = path;
  try {
    if (existsSync(path)) {
      const raw = readFileSync(path, "utf8");
      for (const line of raw.split("\n")) {
        if (!line.trim()) continue;
        try {
          const e = JSON.parse(line) as JournalEntry;
          if (e && typeof e.key === "string" && typeof e.at === "string") entries.set(e.key, e);
        } catch {
          /* skip corrupt line */
        }
      }
    }
  } catch {
    /* unreadable file -> empty journal */
  }
  return entries;
}

function persist(entry: JournalEntry): void {
  try {
    const path = journalPath();
    mkdirSync(join(path, ".."), { recursive: true });
    appendFileSync(path, JSON.stringify(entry) + "\n");
  } catch {
    /* best effort */
  }
}

/** Canonical JSON (sorted object keys) so equal args produce the same digest. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}

export function journalKey(tool: string, args: unknown): string {
  return createHash("sha256").update(`${tool}\n${canonicalJson(args ?? {})}`).digest("hex").slice(0, 24);
}

function prune(now: number): void {
  if (!entries) return;
  const ttl = journalTtlMs();
  for (const [k, e] of entries) {
    if (now - Date.parse(e.at) > ttl) entries.delete(k);
  }
}

/** Check whether an identical action is blocked. Does not modify state. */
export function journalCheck(tool: string, args: unknown, now: number = Date.now()): JournalVerdict {
  const key = journalKey(tool, args);
  if (!journalEnabled()) return { blocked: false, key };
  const map = ensureLoaded();
  prune(now);
  if (inFlight.has(key)) return { blocked: true, code: "ACTION_IN_FLIGHT", key };
  const e = map.get(key);
  if (e) {
    const state = e.state === "UNKNOWN" ? "ACTION_OUTCOME_UNKNOWN" : "DUPLICATE_ACTION";
    return { blocked: true, code: state, key, entry: e };
  }
  return { blocked: false, key };
}

export function journalBegin(tool: string, args: unknown): string {
  const key = journalKey(tool, args);
  if (journalEnabled()) inFlight.add(key);
  return key;
}

function resultMeta(resultText: string): { chars: number; digest: string; preview: string } {
  return {
    chars: resultText.length,
    digest: createHash("sha256").update(resultText).digest("hex").slice(0, 16),
    preview: resultText.slice(0, 280),
  };
}

export function journalComplete(tool: string, args: unknown, resultText: string, now: number = Date.now()): JournalEntry | null {
  const key = journalKey(tool, args);
  inFlight.delete(key);
  if (!journalEnabled()) return null;
  const map = ensureLoaded();
  const meta = resultMeta(resultText);
  const entry: JournalEntry = {
    key,
    tool,
    state: "CONSUMED",
    at: new Date(now).toISOString(),
    args_digest: key,
    result_chars: meta.chars,
    result_digest: meta.digest,
    preview: meta.preview,
  };
  map.set(key, entry);
  while (map.size > MAX_ENTRIES) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
  persist(entry);
  return entry;
}

export function journalUnknown(tool: string, args: unknown, reason: string, now: number = Date.now()): JournalEntry | null {
  const key = journalKey(tool, args);
  inFlight.delete(key);
  if (!journalEnabled()) return null;
  const map = ensureLoaded();
  const entry: JournalEntry = {
    key,
    tool,
    state: "UNKNOWN",
    at: new Date(now).toISOString(),
    args_digest: key,
    note: reason.slice(0, 200),
  };
  map.set(key, entry);
  persist(entry);
  return entry;
}

/** Clear one key (deliberate retry) or the whole journal. Rewrites the file. */
export function journalClear(key?: string, now: number = Date.now()): { cleared: number } {
  if (!journalEnabled()) return { cleared: 0 };
  const map = ensureLoaded();
  let cleared = 0;
  if (key) {
    if (map.delete(key)) cleared = 1;
    inFlight.delete(key);
  } else {
    cleared = map.size;
    map.clear();
    inFlight.clear();
  }
  void now;
  try {
    const path = journalPath();
    const rest = Array.from(map.values()).map((e) => JSON.stringify(e)).join("\n");
    writeFileSync(path, rest ? rest + "\n" : "");
  } catch {
    /* best effort */
  }
  return { cleared };
}

/** Wipe memory + file (fresh engagement / tests). */
export function journalReset(): void {
  entries = new Map();
  inFlight.clear();
  try {
    writeFileSync(journalPath(), "");
  } catch {
    /* best effort */
  }
}

export function journalStatus(): Record<string, unknown> {
  const map = ensureLoaded();
  const now = Date.now();
  prune(now);
  return {
    enabled: journalEnabled(),
    ttl_sec: Math.round(journalTtlMs() / 1000),
    entries: map.size,
    in_flight: inFlight.size,
    recent: Array.from(map.values())
      .slice(-10)
      .map((e) => ({ key: e.key, tool: e.tool, state: e.state, at: e.at, result_chars: e.result_chars, note: e.note })),
    path: journalPath(),
  };
}

export function journalList(limit = 50): JournalEntry[] {
  const map = ensureLoaded();
  return Array.from(map.values()).slice(-limit);
}
