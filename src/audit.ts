/** Audit log (§45) — structured, append-only, HASH-CHAINED audit events.
 *
 * Every security-relevant action in Blitz Strike emits a structured audit
 * event so the whole pipeline is auditable: who did what, to what target, with
 * what result, tied together by a correlation id.
 *
 * Tamper evidence: each record stores `prev_hash` (the previous record's hash,
 * GENESIS for the first) and `hash = sha256(prev + fields)`. Editing or
 * deleting any record breaks the chain; `auditVerify()` walks the chain and
 * returns the first corrupted line. Legacy records written before the chain
 * existed (no `hash`) are counted and skipped as a prefix.
 *
 * Location: $BLITZSTRIKE_HOME/audit.jsonl (default ~/.blitzstrike/audit.jsonl).
 */
import { appendFileSync, mkdirSync, existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { createHash } from "node:crypto";
import { VERSION } from "./version.js";

function homeDir(): string {
  return process.env.BLITZSTRIKE_HOME ?? join(homedir(), ".blitzstrike");
}

function auditPath(): string {
  return join(homeDir(), "audit.jsonl");
}

/** The `prev_hash` of the first chained record. */
export const AUDIT_GENESIS = "0".repeat(64);

export type AuditEvent =
  | "scope_checked"
  | "tool_started"
  | "tool_finished"
  | "chain_started"
  | "chain_finished"
  | "finding_created"
  | "finding_updated"
  | "validation_started"
  | "validation_finished"
  | "evidence_created"
  | "memory_written"
  | "secret_redacted";

export interface AuditRecord {
  timestamp: string;
  event: AuditEvent;
  actor: string;
  tool?: string;
  tool_version?: string;
  target?: string;
  result?: string;
  correlationId?: string;
  /** Hash of the previous record (AUDIT_GENESIS for the first chained record). */
  prev_hash?: string;
  /** sha256(prev_hash + record fields) — the tamper-evidence link. */
  hash?: string;
}

export interface AuditOptions {
  actor?: string;
  tool?: string;
  target?: string;
  result?: string;
  correlationId?: string;
}

/** The hash chain link: sha256 of prev_hash + the record's stable fields. */
export function auditRowHash(prev: string, r: Omit<AuditRecord, "prev_hash" | "hash">): string {
  const fields = [
    prev,
    r.timestamp,
    r.event,
    r.actor,
    r.tool ?? "",
    r.tool_version ?? "",
    r.target ?? "",
    r.result ?? "",
    r.correlationId ?? "",
  ];
  return createHash("sha256").update(fields.join("\x1f")).digest("hex");
}

// The log can grow large; keep the last link in memory and re-scan only when
// the file size changed (another process appended, or the file was edited).
let cachePath: string | null = null;
let cacheSize = -1;
let cacheHash: string | null = null;

function rememberHash(path: string, size: number, hash: string): string {
  cachePath = path;
  cacheSize = size;
  cacheHash = hash;
  return hash;
}

function lastHash(path: string): string {
  try {
    if (!existsSync(path)) return AUDIT_GENESIS;
    const st = statSync(path);
    if (cachePath === path && cacheSize === st.size && cacheHash) return cacheHash;
    const lines = readFileSync(path, "utf8").split("\n").filter((l) => l.trim());
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const r = JSON.parse(lines[i]) as AuditRecord;
        if (typeof r.hash === "string" && r.hash.length === 64) return rememberHash(path, st.size, r.hash);
      } catch {
        /* skip unparseable line */
      }
    }
    return rememberHash(path, st.size, AUDIT_GENESIS);
  } catch {
    /* unreadable file: start a new chain */
    return AUDIT_GENESIS;
  }
}

/** Append a structured audit event (hash-chained). Returns the record (also persisted). */
export function recordAudit(event: AuditEvent, opts: AuditOptions = {}): AuditRecord {
  const base: Omit<AuditRecord, "prev_hash" | "hash"> = {
    timestamp: new Date().toISOString(),
    event,
    actor: opts.actor ?? "system",
    tool: opts.tool,
    tool_version: VERSION,
    target: opts.target,
    result: opts.result,
    correlationId: opts.correlationId,
  };
  const path = auditPath();
  const prev = lastHash(path);
  const record: AuditRecord = { ...base, prev_hash: prev, hash: auditRowHash(prev, base) };

  try {
    const home = homeDir();
    if (!existsSync(home)) mkdirSync(home, { recursive: true });
    appendFileSync(path, JSON.stringify(record) + "\n");
    rememberHash(path, statSync(path).size, record.hash!);
  } catch {
    // Audit must never crash the pipeline — best-effort persistence.
  }

  return record;
}

export interface AuditVerifyResult {
  ok: boolean;
  total: number;
  /** records that are part of the verified hash chain */
  chained: number;
  /** pre-chain legacy records (no hash) seen as a prefix */
  legacy: number;
  /** 1-based line of the first corrupted record, or null */
  first_bad_line: number | null;
  error?: string;
}

/** Walk the audit chain and report the first tampered/missing link. */
export function auditVerify(): AuditVerifyResult {
  const path = auditPath();
  if (!existsSync(path)) return { ok: true, total: 0, chained: 0, legacy: 0, first_bad_line: null };
  let lines: string[];
  try {
    lines = readFileSync(path, "utf8").split("\n").filter((l) => l.trim());
  } catch (err) {
    return { ok: false, total: 0, chained: 0, legacy: 0, first_bad_line: 1, error: `unreadable: ${String((err as Error)?.message ?? err)}` };
  }
  let prev = AUDIT_GENESIS;
  let chained = 0;
  let legacy = 0;
  let started = false;
  const fail = (line: number, error: string): AuditVerifyResult => ({
    ok: false,
    total: lines.length,
    chained,
    legacy,
    first_bad_line: line,
    error,
  });
  for (let i = 0; i < lines.length; i++) {
    let r: AuditRecord;
    try {
      r = JSON.parse(lines[i]) as AuditRecord;
    } catch {
      return fail(i + 1, "unparseable line");
    }
    const hasLink = typeof r.hash === "string" && typeof r.prev_hash === "string";
    if (!hasLink) {
      if (started) return fail(i + 1, "record without hash inside the chained log");
      legacy += 1;
      continue;
    }
    if (r.prev_hash !== prev) return fail(i + 1, "prev_hash does not match the previous record");
    const expected = auditRowHash(prev, r);
    if (r.hash !== expected) return fail(i + 1, "hash mismatch — record was modified");
    prev = r.hash;
    chained += 1;
    started = true;
  }
  return { ok: true, total: lines.length, chained, legacy, first_bad_line: null };
}

/** Read all audit records (newest last). */
export function listAudit(): AuditRecord[] {
  try {
    const path = auditPath();
    if (!existsSync(path)) return [];
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l) as AuditRecord);
  } catch {
    return [];
  }
}
