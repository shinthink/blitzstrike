/** Reproducible report generator (§38 "Reproducible reports").
 *
 * Emits a deterministic, machine-readable report from a list of canonical
 * Findings. Every report is reproducible: same findings + same build metadata
 * -> byte-identical output (timestamps excluded by default). Two formats:
 * markdown (human) and JSON (machine).
 */
import { sha256 } from "./evidence.js";
import type { Finding } from "./finding.js";
import { dedupFindings } from "./dedup.js";
import { findingWriteup } from "./writeup.js";
import { cvssAssess, type CvssInput } from "./cvss.js";
import { complianceSummary } from "./compliance.js";
import type { CoverageSignals } from "./coverage-signals.js";
import { exposureScore } from "./exposure-score.js";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

/** Default CVSS v3.1 metric set per severity band (fallback when a finding has
 *  no explicit CVSS computed), so every finding carries a score AND a vector. */
const SEVERITY_METRICS: Record<string, CvssInput> = {
  critical: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" },
  high: { AV: "N", AC: "L", PR: "L", UI: "N", S: "U", C: "H", I: "H", A: "N" },
  medium: { AV: "N", AC: "L", PR: "N", UI: "R", S: "U", C: "L", I: "L", A: "N" },
  low: { AV: "N", AC: "H", PR: "N", UI: "R", S: "U", C: "L", I: "N", A: "N" },
  informational: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N" },
};

function effectiveCvss(f: Finding): { score: number; vector: string } {
  const score = f.classification?.cvss_score;
  const vector = f.classification?.cvss_vector;
  if (score != null && vector) return { score, vector };
  const metrics = SEVERITY_METRICS[f.classification?.severity ?? "informational"] ?? SEVERITY_METRICS.informational;
  const a = cvssAssess(metrics);
  return { score: score ?? a.score, vector: vector ?? a.vector };
}

export interface ReportOptions {
  /** Engagement title. */
  title?: string;
  /** Scope/target description. */
  scope?: string;
  /** Build/version identifier for reproducibility. */
  version?: string;
  /** Include generation timestamp (defaults false for byte-reproducibility). */
  include_timestamp?: boolean;
  /** Explicit report ID (defaults to a deterministic BS-xxxxxx derived from title+scope). */
  report_id?: string;
  /** Server-recorded coverage signals (used by the exposure score + coverage section). */
  coverage?: CoverageSignals | null;
}

export interface ReportSummary {
  total_findings: number;
  unique_root_causes: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  confirmed: number;
  false_positives: number;
  evidence_artifacts: number;
  /** Findings with zero evidence records — evidence-first violations. */
  evidence_less_findings: number;
  /** Findings whose HTTP evidence IS grounded in recorded traffic. */
  grounded_findings: number;
  /** Findings whose HTTP evidence is UNGROUNDED (traffic exists, quote not found). */
  ungrounded_findings: number;
}

function summarize(findings: Finding[]): ReportSummary {
  const byStatus: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  let evidenceArtifacts = 0;
  let evidenceLess = 0;
  let grounded = 0;
  let ungrounded = 0;
  for (const f of findings) {
    byStatus[f.status ?? "detected"] = (byStatus[f.status ?? "detected"] ?? 0) + 1;
    const sev = f.classification?.severity ?? "informational";
    bySeverity[sev] = (bySeverity[sev] ?? 0) + 1;
    const arts = f.evidence?.reduce((n, e) => n + (e.artifacts?.length ?? 0), 0) ?? 0;
    evidenceArtifacts += arts;
    if ((f.evidence ?? []).length === 0) evidenceLess += 1;
    if (f.grounding === "grounded") grounded += 1;
    if (f.grounding === "ungrounded") ungrounded += 1;
  }
  const groups = dedupFindings(findings);
  return {
    total_findings: findings.length,
    unique_root_causes: groups.length,
    by_status: byStatus,
    by_severity: bySeverity,
    confirmed: byStatus["confirmed"] ?? 0,
    false_positives: byStatus["false_positive"] ?? 0,
    evidence_artifacts: evidenceArtifacts,
    evidence_less_findings: evidenceLess,
    grounded_findings: grounded,
    ungrounded_findings: ungrounded,
  };
}

/** Deterministic djb2 hash → short hex, for a reproducible report ID. */
function djb2(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h.toString(16).padStart(8, "0").toUpperCase();
}

export function reportMarkdown(findings: Finding[], opts: ReportOptions = {}): string {
  const summary = summarize(findings);
  const lines: string[] = [];
  const title = opts.title ?? "Blitz Strike — Security Assessment Report";
  const scope = opts.scope ?? "(unset)";
  const reportId = opts.report_id ?? `BS-${djb2(`${title}|${scope}`).slice(0, 6)}`;

  lines.push(`# ${title}`);
  lines.push("");

  // 0. Report metadata (Report ID / program-scope / version / date).
  lines.push("## 0. Report Metadata");
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("|-------|-------|");
  lines.push(`| Report ID | \`${reportId}\` |`);
  lines.push(`| Program / Scope | ${scope} |`);
  lines.push(`| Tool version | ${opts.version ?? "unknown"} |`);
  if (opts.include_timestamp) lines.push(`| Generated | ${new Date().toISOString()} |`);
  lines.push("");

  // 1. Executive summary
  const confirmed = findings.filter((f) => f.status === "confirmed");
  const hypotheses = findings.filter((f) => f.status === "hypothesis" || f.status === "validating");
  const fps = findings.filter((f) => f.status === "false_positive");
  const topFinding = confirmed.length
    ? confirmed.reduce((a, b) => ((a.classification?.cvss_score ?? 0) >= (b.classification?.cvss_score ?? 0) ? a : b))
    : findings[0];

  lines.push("## 1. Executive Summary");
  lines.push("");
  lines.push(
    `This assessment of **${scope}** identified **${summary.total_findings}** finding(s): ` +
    `**${confirmed.length}** confirmed, **${hypotheses.length}** hypothesis/hypotheses pending verification, and ` +
    `**${fps.length}** cleared as false positives, spanning **${summary.unique_root_causes}** unique root cause(s).`,
  );
  lines.push("");
  if (topFinding) {
    const tCvss = effectiveCvss(topFinding);
    lines.push(
      `The highest-severity finding is **${topFinding.title}** ` +
      `(${(topFinding.classification?.severity ?? "informational").toUpperCase()}, CVSS ${tCvss.score}). `,
    );
  }
  lines.push(`Detailed findings, reproduction steps, impact, and remediation follow in section 5.`);
  lines.push("");

  if (summary.evidence_less_findings > 0) {
    const evLess = findings.filter((f) => (f.evidence ?? []).length === 0).map((f) => f.id).join(", ");
    lines.push(
      `> ⚠️ **Evidence-first violation:** **${summary.evidence_less_findings}** finding(s) carry NO evidence artifacts (${evLess}). ` +
      `Detection is not proof — every finding must carry the observed artifact (headers, URL, response body). Attach evidence via finding_attach_evidence before finalizing.`,
    );
    lines.push("");
  }

  if (summary.ungrounded_findings > 0) {
    const ug = findings.filter((f) => f.grounding === "ungrounded").map((f) => f.id).join(", ");
    lines.push(
      `> ⚠️ **Ungrounded evidence:** **${summary.ungrounded_findings}** finding(s) carry HTTP evidence that could NOT be located in recorded traffic (${ug}). ` +
      `Treat as UNVERIFIED — re-test, or attach the actual response body captured via traffic_record so the quote is byte-exact.`,
    );
    lines.push("");
  }

  // 2. Scope
  lines.push("## 2. Scope");
  lines.push("");
  lines.push(`- **Target(s):** ${scope}`);
  lines.push(`- **Assessment type:** automated security assessment (reconnaissance → analysis → live verification → report)`);
  lines.push("");

  // 3. Methodology
  lines.push("## 3. Methodology");
  lines.push("");
  lines.push("The engagement followed a deterministic, evidence-first pipeline:");
  lines.push("");
  lines.push("1. **Reconnaissance** — fingerprint, WAF/tech/version detection, crawling, subdomain and API discovery.");
  lines.push("2. **Analysis** — source-to-sink taint/route/complex-bug detection for source; injection/auth/business-logic for live targets.");
  lines.push("3. **Verification** — every candidate validated live with a marker + negative control (and WAF-bypass re-probes); a hit is a HYPOTHESIS until confirmed.");
  lines.push("4. **Report** — findings with derived severity (CVSS), CWE mapping, evidence, and reproduction.");
  lines.push("");

  // 4. Summary of findings
  lines.push("## 4. Summary of Findings");
  lines.push("");
  lines.push("| # | Title | Severity | CVSS | Status | CWE |");
  lines.push("|---|-------|----------|------|--------|-----|");
  if (findings.length === 0) {
    lines.push("| — | _No findings._ | — | — | — | — |");
  } else {
    findings.forEach((f, i) => {
      const sev = f.classification?.severity ?? "informational";
      const cvss = String(effectiveCvss(f).score);
      const cwe = f.classification?.cwe ?? "—";
      lines.push(`| ${i + 1} | ${f.title.replace(/\|/g, "\\|")} | ${sev} | ${cvss} | ${f.status ?? "detected"} | ${cwe} |`);
    });
  }
  lines.push("");

  // 5. Detailed findings
  lines.push("## 5. Detailed Findings");
  lines.push("");
  if (findings.length === 0) {
    lines.push("_No findings to report._");
  } else {
    findings.forEach((f, i) => {
      const w = findingWriteup(f);
      const sev = (f.classification?.severity ?? "informational").toUpperCase();
      const cvss = effectiveCvss(f);
      const cwe = f.classification?.cwe;
      const cweName = f.classification?.cwe_name;
      const target = [f.target?.host, f.target?.endpoint].filter(Boolean).join("");

      lines.push(`### 5.${i + 1} ${f.id ?? `finding-${i + 1}`} — ${f.title}`);
      lines.push("");
      lines.push("| Field | Value |");
      lines.push("|-------|-------|");
      lines.push(`| Severity | **${sev}** (CVSS ${cvss.score}) |`);
      if (cwe) lines.push(`| CWE | ${cwe}${cweName ? ` — ${cweName}` : ""} |`);
      lines.push(`| Status | \`${f.status ?? "detected"}\` |`);
      lines.push(`| Confidence | ${f.confidence ?? "—"} (${f.confidence_level ?? "unscored"}) |`);
      if (target) lines.push(`| Affected | ${target} |`);
      if (f.target?.endpoint) lines.push(`| Endpoint | \`${f.target.endpoint}\` |`);
      if (f.target?.param) lines.push(`| Parameter | \`${f.target.param}\` |`);
      if (f.target?.method) lines.push(`| Method | \`${f.target.method}\` |`);
      if (f.source?.type || f.source?.name) lines.push(`| Source | ${f.source?.type ?? ""} \`${f.source?.name ?? ""}\``);
      if (f.sink?.type || f.sink?.symbol) lines.push(`| Sink | ${f.sink?.type ?? ""}${f.sink?.symbol ? ` \`${f.sink.symbol}\`` : ""}`);
      lines.push(`| CVSS vector | \`${cvss.vector}\` |`);
      lines.push("");
      lines.push("**Description**");
      lines.push("");
      lines.push(w.description);
      lines.push("");
      lines.push("**Root Cause**");
      lines.push("");
      lines.push(w.root_cause);
      lines.push("");
      if (w.reproduction.length) {
        lines.push("**Steps to Reproduce**");
        lines.push("");
        w.reproduction.forEach((s, ri) => lines.push(`${ri + 1}. ${s}`));
        lines.push("");
      }
      lines.push("**Impact**");
      lines.push("");
      lines.push(w.impact);
      lines.push("");
      lines.push("**Remediation**");
      lines.push("");
      lines.push(w.remediation);
      lines.push("");
      if (w.references.length) {
        lines.push("**References**");
        lines.push("");
        w.references.forEach((r) => lines.push(`- ${r}`));
        lines.push("");
      }
      lines.push("---");
      lines.push("");
    });
  }

  // 6. Compliance Mapping — the frameworks a CISO/auditor must answer to.
  lines.push("## 6. Compliance Mapping");
  lines.push("");
  const comp = complianceSummary(findings.map((f) => f.classification?.cwe ?? null));
  if (comp.total_mapped === 0) {
    lines.push("No CWE-tagged findings to map.");
  } else {
    lines.push("Maps each finding's CWE to OWASP Top 10 (2021), OWASP ASVS v4.0, PCI DSS v4.0, ISO 27001:2022 (Annex A), and NIST SP 800-53.");
    lines.push("");
    for (const m of comp.mappings) {
      lines.push(`- **${m.cwe}** ${m.name}`);
      if (m.owasp_top10) lines.push(`  - OWASP Top 10: \`${m.owasp_top10}\``);
      if (m.asvs.length) lines.push(`  - ASVS v4.0: \`${m.asvs.join(", ")}\``);
      if (m.pci.length) lines.push(`  - PCI DSS v4.0: \`${m.pci.join(", ")}\``);
      if (m.iso.length) lines.push(`  - ISO 27001:2022: \`${m.iso.join(", ")}\``);
      if (m.nist.length) lines.push(`  - NIST 800-53: \`${m.nist.join(", ")}\``);
    }
    if (comp.total_unmapped > 0) {
      lines.push("");
      lines.push(`_${comp.total_unmapped} finding(s) had no CWE and were not mapped._`);
    }
  }
  lines.push("");

  // 7. Recommendations
  lines.push("## 7. Recommendations");
  lines.push("");
  if (findings.length === 0) {
    lines.push("No findings — no remediation required.");
  } else {
    const ordered = [...findings].sort(
      (a, b) => (b.classification?.cvss_score ?? 0) - (a.classification?.cvss_score ?? 0),
    );
    ordered.forEach((f, i) => {
      lines.push(`${i + 1}. **${f.title}** — ${findingWriteup(f).remediation}`);
    });
  }
  lines.push("");

  // 8. Appendix — hypotheses + false positives
  lines.push("## 8. Appendix");
  lines.push("");
  if (hypotheses.length) {
    lines.push("### Unverified hypotheses (kept for follow-up)");
    lines.push("");
    hypotheses.forEach((f) => lines.push(`- ${f.title} (\`${f.status}\`)`));
    lines.push("");
  }
  if (fps.length) {
    lines.push("### Cleared false positives");
    lines.push("");
    fps.forEach((f) => lines.push(`- ${f.title}`));
    lines.push("");
  }
  lines.push(`- **Blitz Strike version:** ${opts.version ?? "unknown"}`);
  if (opts.include_timestamp) lines.push(`- **Generated:** ${new Date().toISOString()}`);

  // 9. Exposure score — deterministic from the findings + server-recorded coverage.
  const score = exposureScore({ findings, coverage: opts.coverage ?? null });
  lines.push("");
  lines.push("## 9. Exposure Score");
  lines.push("");
  lines.push(
    `**Status:** ${score.status}` +
      (score.rating !== null ? ` — **${score.rating}/100**, grade **${score.grade}**` : ""),
  );
  if (score.status_reasons.length) {
    lines.push("");
    for (const r of score.status_reasons) lines.push(`- ${r.text}`);
  }
  if (score.rating !== null) {
    lines.push("");
    lines.push(
      `Penalty sum **${score.penalty_sum}** over ${score.counts.units} unit(s); ` +
        `${score.counts.counted} counted finding(s), ${score.counts.excluded} excluded.`,
    );
    if (score.top_classes.length) {
      lines.push("");
      lines.push(
        "Top weakness classes: " +
          score.top_classes.map((c) => `**${c.weakness_class}** (${c.penalty}, ${Math.round(c.share * 100)}%)`).join(", "),
      );
    }
    if (score.caps_applied.length) {
      lines.push("");
      lines.push("Caps applied: " + score.caps_applied.map((c) => `${c.rule} = ${c.cap}`).join(", "));
    }
    if (score.next_cap_level) {
      lines.push("");
      lines.push(score.next_cap_level.text);
    }
  }
  lines.push("");
  lines.push("_The rating covers what this campaign found in its tested scope only — not a security level, compliance statement or probability of breach; a rating of 100 means no weakness was found in the tested scope, never a proof of absence._");
  lines.push("");

  // 10. Coverage & limitations.
  lines.push("## 10. Coverage & Limitations");
  lines.push("");
  if (opts.coverage) {
    const c = opts.coverage;
    const floors = coverageFloorsForReport(c);
    lines.push("| Field | Value |");
    lines.push("|-------|-------|");
    lines.push(`| Campaign kind | ${c.campaign_kind} |`);
    lines.push(`| Campaign status | ${c.status} |`);
    lines.push(`| Measured duration | ${c.measured_duration_seconds ?? "n/a"} s |`);
    lines.push(`| Agents dispatched | ${c.agents.length} |`);
    lines.push(`| Assets registered | ${c.assets.length} |`);
    lines.push(`| Tool calls executed | ${c.commands_executed} |`);
    lines.push(`| Coverage floor | ${floors.met ? "met" : `NOT met — ${floors.failures.join("; ")}`} |`);
  } else {
    lines.push("No server-recorded coverage signals were supplied — the exposure score is **not rated**.");
  }
  lines.push("");
  lines.push("**Limitations**");
  lines.push("");
  for (const l of REPORT_LIMITATIONS) lines.push(`- ${l}`);
  lines.push("");

  return lines.join("\n") + "\n";
}

/** Inline floor check for the coverage table (kept local so report.ts stays dependency-light). */
function coverageFloorsForReport(c: CoverageSignals): { met: boolean; failures: string[] } {
  const failures: string[] = [];
  if (c.status !== "completed") failures.push("campaign not completed");
  if (c.measured_duration_seconds === null || c.measured_duration_seconds < 1800) failures.push("measured duration under 1800s");
  if (c.agents.length < 2) failures.push("fewer than 2 agents");
  if (c.assets.length < 1) failures.push("fewer than 1 asset");
  if (c.commands_executed < 10) failures.push("fewer than 10 tool calls");
  return { met: failures.length === 0, failures };
}

const REPORT_LIMITATIONS: string[] = [
  "This report covers only the tested scope; the absence of a finding is not proof that the system is secure.",
  "A rating of 100 means no weakness was found in the tested scope — never a proof of absence.",
  "Severity and proof level are reported by the testing agent with evidence on file; the score normalises them but does not re-verify them.",
  "Coverage floors are presence and volume signals, not proof that every test of a weakness class was run.",
  "Not a compliance statement: organisational measures are not assessed by a technical test.",
];

export function reportJson(findings: Finding[], opts: ReportOptions = {}): string {
  const summary = summarize(findings);
  const exposure = exposureScore({ findings, coverage: opts.coverage ?? null });
  const payload = {
    title: opts.title ?? "Blitz Strike — Security Assessment Report",
    scope: opts.scope ?? null,
    version: opts.version ?? null,
    summary,
    exposure_score: exposure,
    findings,
    integrity: sha256(JSON.stringify({ summary, findings })),
  };
  return JSON.stringify(payload, null, 2);
}

// ---------------------------------------------------------------------------
// Persistence — write the report to a `reports/` directory so an engagement
// produces an on-disk .md/.json deliverable, not just an in-memory string.
// ---------------------------------------------------------------------------

const REPORT_DIR = process.env.BLITZSTRIKE_REPORT_DIR ?? join(homedir(), ".blitzstrike", "reports");

/** Sanitize a title/scope into a filename-safe slug. */
function slugify(s: string): string {
  const slug = s
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/\./g, "_")
    .slice(0, 60);
  return slug || "engagement";
}

/** Write the report content to the reports dir. Returns the on-disk path. */
export function saveReport(content: string, opts: ReportOptions & { format?: "markdown" | "json" } = {}): { path: string; dir: string; filename: string } {
  mkdirSync(REPORT_DIR, { recursive: true });
  const slug = slugify(opts.scope ?? opts.title ?? "engagement");
  const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const ext = opts.format === "json" ? "json" : "md";
  const filename = `${slug}-${ts}.${ext}`;
  const path = join(REPORT_DIR, filename);
  writeFileSync(path, content, "utf8");
  return { path, dir: REPORT_DIR, filename };
}

// ---------------------------------------------------------------------------
// Per-finding, per-scope reports — the HackerOne-grade deliverable where EACH
// finding is its own report file, organized under a per-scope directory:
//
//   reports/<scope_slug>/
//     findings/<severity>_<vuln_slug>.md   (one HackerOne-grade report per finding)
//     SUMMARY.md                            (index of all findings)
//     metadata.json                         (structured, automation-friendly)
//
// This keeps a clean findings/ dir (valid findings only) separate from evidence,
// and matches the bug-bounty convention of one submission per vulnerability.
// ---------------------------------------------------------------------------

const PRIORITY: Record<string, string> = { critical: "P1", high: "P2", medium: "P3", low: "P4", informational: "P5" };

function findingSlug(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "finding";
}

/** A single HackerOne-grade finding report (markdown). */
export function findingReport(f: Finding): string {
  const w = findingWriteup(f);
  const sev = f.classification?.severity ?? "informational";
  const cwe = f.classification?.cwe ?? "";
  const cweName = f.classification?.cwe_name ?? "";
  const target = [f.target?.host, f.target?.endpoint].filter(Boolean).join("");
  const cvss = f.classification?.cvss_score != null ? ` — CVSS ${f.classification.cvss_score}` : "";

  const lines: string[] = [];
  lines.push(`# ${f.title}`);
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("|-------|-------|");
  lines.push(`| **Severity** | ${sev} (${PRIORITY[sev] ?? "P4"})${cvss} |`);
  if (cwe) lines.push(`| **CWE** | ${cwe}${cweName ? ` — ${cweName}` : ""} |`);
  lines.push(`| **Status** | ${f.status} |`);
  if (target) lines.push(`| **Target** | ${target} |`);
  if (f.chain?.name) lines.push(`| **Attack chain** | ${f.chain.name} |`);
  lines.push("");
  lines.push("## Summary");
  lines.push("");
  lines.push(w.description);
  lines.push("");
  lines.push("## Root Cause");
  lines.push("");
  lines.push(w.root_cause);
  lines.push("");
  lines.push("## Steps to Reproduce");
  lines.push("");
  for (const step of w.reproduction) lines.push(`1. ${step}`);
  lines.push("");
  lines.push("## Impact");
  lines.push("");
  lines.push(w.impact);
  lines.push("");
  lines.push("## Remediation");
  lines.push("");
  lines.push(w.remediation);
  lines.push("");
  lines.push("## References");
  lines.push("");
  for (const ref of w.references) lines.push(`- ${ref}`);
  lines.push("");
  if ((f.evidence?.length ?? 0) > 0) {
    lines.push("## Evidence");
    lines.push("");
    for (const ev of f.evidence) {
      const desc = ev.description ?? ev.type ?? "evidence";
      lines.push(`- [${ev.type ?? "record"}] ${desc}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

/** Write one report file per finding into a per-scope directory + SUMMARY.md +
 *  metadata.json. Returns the on-disk layout. */
export function perFindingReports(findings: Finding[], opts: ReportOptions = {}): Record<string, unknown> {
  const slug = slugify(opts.scope ?? opts.title ?? "engagement");
  const dir = join(REPORT_DIR, slug);
  const findingsDir = join(dir, "findings");
  mkdirSync(findingsDir, { recursive: true });

  const files: Array<{ path: string; filename: string; severity: string; title: string }> = [];
  for (const f of findings) {
    const sev = f.classification?.severity ?? "informational";
    const filename = `${sev}_${findingSlug(f.title)}.md`;
    const path = join(findingsDir, filename);
    writeFileSync(path, findingReport(f), "utf8");
    files.push({ path, filename, severity: sev, title: f.title });
  }

  // SUMMARY.md — an index of every per-finding report.
  const bySeverity: Record<string, number> = {};
  for (const f of findings) {
    const s = f.classification?.severity ?? "informational";
    bySeverity[s] = (bySeverity[s] ?? 0) + 1;
  }
  const summaryLines: string[] = [];
  summaryLines.push(`# ${opts.title ?? "Engagement"} — Findings Summary`);
  summaryLines.push("");
  if (opts.scope) summaryLines.push(`**Scope:** ${opts.scope}`);
  summaryLines.push(`**Total findings:** ${findings.length}`);
  summaryLines.push("");
  summaryLines.push("| Severity | Count |");
  summaryLines.push("|----------|-------|");
  for (const [s, n] of Object.entries(bySeverity).sort((a, b) => (PRIORITY[a[0]] ?? "P9") < (PRIORITY[b[0]] ?? "P9") ? -1 : 1)) {
    summaryLines.push(`| ${s} | ${n} |`);
  }
  summaryLines.push("");
  summaryLines.push("| # | Finding | Severity | File |");
  summaryLines.push("|---|---------|----------|------|");
  files.forEach((fl, i) => {
    summaryLines.push(`| ${i + 1} | ${fl.title} | ${fl.severity} | [${fl.filename}](findings/${fl.filename}) |`);
  });
  summaryLines.push("");
  const summaryPath = join(dir, "SUMMARY.md");
  writeFileSync(summaryPath, summaryLines.join("\n"), "utf8");

  // metadata.json — structured, automation-friendly.
  const meta = {
    title: opts.title ?? "Engagement",
    scope: opts.scope ?? null,
    version: opts.version ?? null,
    total_findings: findings.length,
    by_severity: bySeverity,
    findings: files.map((fl) => ({ title: fl.title, severity: fl.severity, file: join("findings", fl.filename) })),
  };
  const metadataPath = join(dir, "metadata.json");
  writeFileSync(metadataPath, JSON.stringify(meta, null, 2) + "\n", "utf8");

  return {
    dir,
    findings_dir: findingsDir,
    summary_path: summaryPath,
    metadata_path: metadataPath,
    total: findings.length,
    files,
  };
}
