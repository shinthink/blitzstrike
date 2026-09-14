/** Engagement checkpoints — durable per-target state so an engagement can be
 *  RESUMED instead of re-run from zero when the client disconnects, the context
 *  is compacted, or the process restarts.
 *
 *  One JSON file per (target, scope): $BLITZSTRIKE_HOME/checkpoints/<id>.json
 *
 *  Phases written by runLiveEngagement:
 *    "recon"    — the live recon result is on disk (crawl, versions, API map…)
 *    "scanned"  — recon + findings + tested params are on disk (full sweep done)
 *    "complete" — a report was generated for this target; the next run is fresh
 *
 *  Writes are atomic (tmp file + rename), the state carries a schema version
 *  and the Blitz version so an incompatible checkpoint is ignored instead of
 *  mis-read. TTL (default 24h, BLITZ_CHECKPOINT_TTL_SEC) expires stale state.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { VERSION } from "./version.js";

export const CHECKPOINT_SCHEMA = 1;
export const CHECKPOINT_DEFAULT_TTL_SEC = 86_400;

export type CheckpointPhase = "recon" | "scanned" | "complete";

export interface EngagementCheckpoint {
  schema: number;
  id: string;
  target: string;
  scope: string;
  mode: string;
  kind: "live" | "source";
  phase: CheckpointPhase;
  created_at: string;
  updated_at: string;
  version: string;
  /** Serialized LiveReconResult (objective data only). */
  recon: Record<string, unknown> | null;
  /** Serialized Finding objects produced by the sweep (before verification). */
  findings: unknown[];
  /** Parameters tested with a marker + negative control that did NOT reflect. */
  tested?: unknown[];
  note?: string;
}

function homeDir(): string {
  return process.env.BLITZSTRIKE_HOME ?? join(homedir(), ".blitzstrike");
}

export function checkpointDir(): string {
  return join(homeDir(), "checkpoints");
}

/** Normalise a target for keying: lowercase scheme+host, strip trailing slash,
 *  keep the path's case (URL paths are case-sensitive). */
export function normalizeTargetKey(target: string): string {
  const raw = target.trim();
  try {
    const u = new URL(raw);
    const path = u.pathname.replace(/\/+$/, "");
    return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${path}${u.search}`;
  } catch {
    return raw.replace(/\/+$/, "");
  }
}

/** Stable id from target + scope (case-insensitive host, trimmed). */
export function checkpointId(target: string, scope = ""): string {
  const t = normalizeTargetKey(target);
  return createHash("sha256").update(`${t}\u0000${scope.trim()}`).digest("hex").slice(0, 16);
}

export function checkpointPath(target: string, scope = ""): string {
  return join(checkpointDir(), `${checkpointId(target, scope)}.json`);
}

function ttlMs(): number {
  const n = Number(process.env.BLITZ_CHECKPOINT_TTL_SEC ?? "");
  return Number.isFinite(n) && n > 0 ? n * 1000 : CHECKPOINT_DEFAULT_TTL_SEC * 1000;
}

function isCheckpoint(v: unknown): v is EngagementCheckpoint {
  if (!v || typeof v !== "object") return false;
  const c = v as Partial<EngagementCheckpoint>;
  return (
    c.schema === CHECKPOINT_SCHEMA &&
    typeof c.id === "string" &&
    typeof c.target === "string" &&
    (c.phase === "recon" || c.phase === "scanned" || c.phase === "complete") &&
    (c.recon === null || typeof c.recon === "object") &&
    Array.isArray(c.findings)
  );
}

/** Load a usable checkpoint (schema + version + TTL + not complete + mode), or null. */
export function loadCheckpoint(
  target: string,
  scope = "",
  opts: { now?: number; mode?: string } = {},
): EngagementCheckpoint | null {
  const now = opts.now ?? Date.now();
  const path = checkpointPath(target, scope);
  try {
    if (!existsSync(path)) return null;
    const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
    if (!isCheckpoint(raw)) return null;
    if (raw.phase === "complete") return null;
    if (raw.version !== VERSION) return null;
    if (opts.mode !== undefined && raw.mode !== opts.mode) return null;
    const updated = Date.parse(raw.updated_at);
    if (!Number.isFinite(updated) || now - updated > ttlMs()) return null;
    return raw;
  } catch {
    return null;
  }
}

/** Atomic write (tmp + rename) of the checkpoint. Returns the path. */
export function saveCheckpoint(input: Omit<EngagementCheckpoint, "schema" | "id" | "created_at" | "updated_at" | "version"> & {
  created_at?: string;
  updated_at?: string;
}): EngagementCheckpoint {
  const now = new Date().toISOString();
  const cp: EngagementCheckpoint = {
    schema: CHECKPOINT_SCHEMA,
    id: checkpointId(input.target, input.scope),
    created_at: input.created_at ?? now,
    updated_at: input.updated_at ?? now,
    version: VERSION,
    target: input.target,
    scope: input.scope,
    mode: input.mode,
    kind: input.kind,
    phase: input.phase,
    recon: input.recon,
    findings: input.findings,
    ...(input.tested !== undefined ? { tested: input.tested } : {}),
    ...(input.note !== undefined ? { note: input.note } : {}),
  };
  try {
    const dir = checkpointDir();
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const path = join(dir, `${cp.id}.json`);
    const tmp = `${path}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
    writeFileSync(tmp, JSON.stringify(cp));
    renameSync(tmp, path);
  } catch {
    /* checkpointing is best-effort: never break the engagement */
  }
  return cp;
}

export function clearCheckpoint(target: string, scope = ""): boolean {
  const path = checkpointPath(target, scope);
  try {
    if (!existsSync(path)) return false;
    unlinkSync(path);
    return true;
  } catch {
    return false;
  }
}

/** Mark a checkpoint completed (report generated): the next engagement is fresh. */
export function completeCheckpoint(cp: EngagementCheckpoint): EngagementCheckpoint {
  return saveCheckpoint({ ...cp, phase: "complete", updated_at: new Date().toISOString(), note: "report generated" });
}

/**
 * Mark checkpoints complete when a report is generated. Matches by the report's
 * scope string or by any finding target host/url, so generate_report does not
 * need the original target argument.
 */
export function completeCheckpointsFor(opts: { scope?: string; findings?: unknown[] }): string[] {
  const done: string[] = [];
  const origins = new Set<string>();
  const urls = new Set<string>();
  for (const f of opts.findings ?? []) {
    const t = (f as { target?: { host?: string; endpoint?: string } })?.target;
    if (t?.host) {
      urls.add(normalizeTargetKey(t.host));
      try {
        origins.add(new URL(t.host).origin.toLowerCase());
      } catch {
        /* not a URL: matched through `scope` below */
      }
    }
  }
  const scope = (opts.scope ?? "").trim().toLowerCase();
  try {
    const dir = checkpointDir();
    if (!existsSync(dir)) return done;
    for (const file of readdirSync(dir)) {
      if (!file.endsWith(".json")) continue;
      const path = join(dir, file);
      try {
        const cp = JSON.parse(readFileSync(path, "utf8")) as EngagementCheckpoint;
        if (!isCheckpoint(cp) || cp.phase === "complete") continue;
        const target = normalizeTargetKey(cp.target);
        let origin = "";
        try {
          origin = new URL(cp.target).origin.toLowerCase();
        } catch {
          /* not a URL */
        }
        const matched =
          urls.has(target) ||
          (origin !== "" && origins.has(origin)) ||
          (scope !== "" && (cp.scope.trim().toLowerCase() === scope || cp.target.trim().toLowerCase() === scope));
        if (matched) {
          completeCheckpoint(cp);
          done.push(cp.id);
        }
      } catch {
        /* skip unreadable checkpoint */
      }
    }
  } catch {
    /* no dir */
  }
  return done;
}

/** Summary list for status output (id, target, phase, updated_at). */
export function listCheckpoints(): Array<{ id: string; target: string; scope: string; phase: CheckpointPhase; updated_at: string; findings: number }> {
  const out: Array<{ id: string; target: string; scope: string; phase: CheckpointPhase; updated_at: string; findings: number }> = [];
  try {
    const dir = checkpointDir();
    if (!existsSync(dir)) return out;
    for (const file of readdirSync(dir)) {
      if (!file.endsWith(".json")) continue;
      try {
        const cp = JSON.parse(readFileSync(join(dir, file), "utf8")) as EngagementCheckpoint;
        if (!isCheckpoint(cp)) continue;
        out.push({ id: cp.id, target: cp.target, scope: cp.scope, phase: cp.phase, updated_at: cp.updated_at, findings: cp.findings.length });
      } catch {
        /* skip */
      }
    }
  } catch {
    /* no dir */
  }
  return out.sort((a, b) => b.updated_at.localeCompare(a.updated_at));
}
