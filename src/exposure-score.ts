/** Exposure score — a deterministic, explainable rating of what one campaign
 *  found in its tested scope (0-100, grade A-E).
 *
 *  Adapted from the "exposure rating" methodology: first a STATUS is decided
 *  (not_rated / limited / rated) from the server-recorded coverage signals,
 *  then a penalty is computed per asset × weakness class, capped by the worst
 *  evidence still open, and finally graded.
 *
 *  It is NOT a security level, compliance statement or probability of breach:
 *  100 means "no weakness was found in the tested scope", never a proof of
 *  absence. Weights and caps are expert-set product rules (not scientifically
 *  validated); the score normalises the severity/proof the testing agent
 *  reported, it does not re-verify it.
 */
import type { CoverageSignals } from "./coverage-signals.js";
import {
  MIN_DURATION_SECONDS,
  MIN_AGENTS,
  MIN_ASSETS,
  MIN_COMMANDS,
  NO_SEVERITY_FILTER,
  REDUCED_NOISE,
  verifyCoverageDigest,
} from "./coverage-signals.js";

export type ScoreSeverity = "critical" | "high" | "medium" | "low" | "info";
export type ScoreProof = "exploited" | "confirmed" | "unconfirmed";

export const SEVERITY_WEIGHT: Record<ScoreSeverity, number> = {
  critical: 30,
  high: 15,
  medium: 5,
  low: 2,
  info: 0,
};
export const PROOF_FACTOR: Record<ScoreProof, number> = {
  exploited: 1.0,
  confirmed: 0.8,
  unconfirmed: 0.5,
};
export const UNIT_INCREMENT = 0.1;
export const UNIT_INCREMENT_CAP = 0.3;
export const CLASS_SPREAD = 0.25;
export const CLASS_SPREAD_CAP = 0.5;
export const LIMITED_CAP = 69;

/** Caps by worst evidence still open. */
export const CAPS: Array<{ rule: string; severity: ScoreSeverity; proof: ScoreProof; cap: number }> = [
  { rule: "exploited_critical", severity: "critical", proof: "exploited", cap: 39 },
  { rule: "confirmed_critical", severity: "critical", proof: "confirmed", cap: 49 },
  { rule: "exploited_high", severity: "high", proof: "exploited", cap: 59 },
];

/** Grade bands (rating >= threshold). */
export const GRADES: Array<[string, number]> = [
  ["A", 90],
  ["B", 75],
  ["C", 60],
  ["D", 40],
  ["E", 0],
];

const SEVERITY_ALIAS: Record<string, ScoreSeverity> = {
  critical: "critical", crit: "critical",
  high: "high",
  medium: "medium", med: "medium", moderate: "medium",
  low: "low",
  info: "info", informational: "info", information: "info", none: "info",
};

/** CWE -> coarse weakness family (several agent names for one flaw land here). */
const CWE_CLASS: Record<string, string> = {
  "79": "xss", "80": "xss", "83": "xss", "87": "xss",
  "89": "sql_injection", "90": "sql_injection", "943": "sql_injection",
  "918": "ssrf",
  "611": "xxe",
  "78": "code_execution", "77": "code_execution", "94": "code_execution",
  "1336": "code_execution", "502": "code_execution",
  "22": "file_access", "23": "file_access", "98": "file_access", "36": "file_access",
  "434": "file_upload",
  "352": "csrf",
  "601": "open_redirect",
  "639": "access_control", "862": "access_control", "863": "access_control",
  "915": "access_control", "285": "access_control",
  "287": "authentication", "306": "authentication", "347": "authentication",
  "640": "authentication", "798": "authentication",
  "200": "information_disclosure", "209": "information_disclosure", "319": "cryptographic_failure",
  "327": "cryptographic_failure",
  "1321": "prototype_pollution",
  "693": "security_misconfiguration", "16": "security_misconfiguration",
};

/** Minimal finding shape the score reads (a canonical Finding is assignable). */
export interface ScoreFinding {
  id?: string;
  status?: string;
  title?: string;
  classification?: { severity?: string; cwe?: string; cwe_name?: string; cvss_score?: number; cvss_vector?: string };
  target?: { host?: string; endpoint?: string; path?: string };
  sink?: { type?: string };
  confidence_level?: string;
  validation?: { performed?: boolean; status?: string };
  /** Optional explicit proof level (a Finder may set it); otherwise derived. */
  proof_level?: ScoreProof;
}

export interface ScoreReason {
  code: string;
  text: string;
}

export interface ClassPenalty {
  weakness_class: string;
  class_penalty: number;
  top_unit_penalty: number;
  spread: number;
  units: number;
}

export interface ExposureScoreResult {
  schema: "blitzstrike-exposure-score/1";
  methodology_version: "blitzstrike-exposure-score/1";
  status: "not_rated" | "limited" | "rated";
  rating: number | null;
  grade: string | null;
  status_reasons: ScoreReason[];
  penalty_sum: number | null;
  class_penalties: ClassPenalty[];
  top_classes: Array<{ weakness_class: string; penalty: number; share: number }>;
  caps_applied: Array<{ rule: string; cap: number; finding_ids: string[] }>;
  next_cap_level: { rule: string; cap: number; finding_ids: string[]; score_without: number | null; text: string } | null;
  counts: { findings: number; counted: number; excluded: number; units: number };
  coverage: {
    campaign_kind: string | null;
    status: string | null;
    measured_duration_seconds: number | null;
    agents: number;
    assets: number;
    commands_executed: number;
    digest_ok: boolean;
  } | null;
  notes: string[];
}

function normCwe(cwe?: string): string {
  return (cwe ?? "").toUpperCase().replace(/^CWE-?/, "").trim();
}

/** Normalise a severity value (aliases + informational->info); unknown -> high. */
export function scoreSeverity(f: ScoreFinding): ScoreSeverity {
  const raw = (f.classification?.severity ?? "").toLowerCase().trim();
  return SEVERITY_ALIAS[raw] ?? "high";
}

/** Coarse weakness family for a finding (CWE first, then sink type, else cwe_<n>/other). */
export function weaknessClassOf(f: ScoreFinding): string {
  const cwe = normCwe(f.classification?.cwe);
  if (cwe && CWE_CLASS[cwe]) return CWE_CLASS[cwe];
  const sink = (f.sink?.type ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  if (sink) return sink;
  return cwe ? `cwe_${cwe}` : "other";
}

export function proofOf(f: ScoreFinding): ScoreProof {
  if (f.proof_level === "exploited" || f.proof_level === "confirmed" || f.proof_level === "unconfirmed") return f.proof_level;
  if (f.status === "confirmed") return "confirmed";
  if (f.confidence_level === "confirmed" && f.validation?.performed) return "confirmed";
  return "unconfirmed";
}

/** A false positive / rejected / out-of-scope finding is not counted at all. */
export function isExcludedFinding(f: ScoreFinding): boolean {
  const s = (f.status ?? "").toLowerCase();
  return s === "false_positive" || s === "rejected" || s === "out_of_scope";
}

function assetOf(f: ScoreFinding): string {
  return (f.target?.host || f.target?.path || f.target?.endpoint || "target").toLowerCase();
}

function fingerprintOf(f: ScoreFinding): string {
  const cwe = normCwe(f.classification?.cwe) || weaknessClassOf(f);
  const where = (f.target?.endpoint || f.target?.path || "").toLowerCase();
  return `${cwe}|${where}`;
}

function round2(x: number): number {
  return Math.round(x * 100) / 100;
}

function halfUp(x: number): number {
  return Math.floor(x + 0.5);
}

export function gradeOf(rating: number): string {
  for (const [grade, threshold] of GRADES) if (rating >= threshold) return grade;
  return "E";
}

interface UnitAgg {
  key: string;
  asset: string;
  weakness_class: string;
  finding_ids: string[];
  fingerprints: Set<string>;
  headPenalty: number;
  headSeverity: ScoreSeverity;
  headProof: ScoreProof;
  headFindingId: string;
}

function buildUnits(findings: ScoreFinding[]): Map<string, UnitAgg> {
  const units = new Map<string, UnitAgg>();
  for (const f of findings) {
    if (isExcludedFinding(f)) continue;
    const sev = scoreSeverity(f);
    if (sev === "info") continue;
    const cls = weaknessClassOf(f);
    const asset = assetOf(f);
    const key = `${asset}|${cls}`;
    const proof = proofOf(f);
    const pen = SEVERITY_WEIGHT[sev] * PROOF_FACTOR[proof];
    let u = units.get(key);
    if (!u) {
      u = {
        key, asset, weakness_class: cls, finding_ids: [], fingerprints: new Set(),
        headPenalty: -1, headSeverity: sev, headProof: proof, headFindingId: String(f.id ?? ""),
      };
      units.set(key, u);
    }
    u.finding_ids.push(String(f.id ?? ""));
    u.fingerprints.add(fingerprintOf(f));
    if (pen > u.headPenalty) {
      u.headPenalty = pen;
      u.headSeverity = sev;
      u.headProof = proof;
      u.headFindingId = String(f.id ?? "");
    }
  }
  return units;
}

function components(units: Map<string, UnitAgg>): ClassPenalty[] {
  const byClass = new Map<string, Array<{ penalty: number }>>();
  for (const u of units.values()) {
    const extra = Math.max(0, u.fingerprints.size - 1);
    const inc = Math.min(UNIT_INCREMENT_CAP, UNIT_INCREMENT * extra);
    const penalty = round2(u.headPenalty * (1 + inc));
    const arr = byClass.get(u.weakness_class) ?? [];
    arr.push({ penalty });
    byClass.set(u.weakness_class, arr);
  }
  const out: ClassPenalty[] = [];
  for (const cls of [...byClass.keys()].sort()) {
    const rows = (byClass.get(cls) ?? []).sort((a, b) => b.penalty - a.penalty);
    const top = rows[0]?.penalty ?? 0;
    const restSum = rows.slice(1).reduce((n, r) => n + r.penalty, 0);
    const spread = round2(Math.min(CLASS_SPREAD_CAP * top, CLASS_SPREAD * restSum));
    out.push({
      weakness_class: cls,
      class_penalty: round2(top + spread),
      top_unit_penalty: round2(top),
      spread,
      units: rows.length,
    });
  }
  out.sort((a, b) => b.class_penalty - a.class_penalty || a.weakness_class.localeCompare(b.weakness_class));
  return out;
}

function capsFor(findings: ScoreFinding[]): Array<{ rule: string; cap: number; finding_ids: string[] }> {
  const out: Array<{ rule: string; cap: number; finding_ids: string[] }> = [];
  for (const c of CAPS) {
    const ids = findings
      .filter((f) => !isExcludedFinding(f) && scoreSeverity(f) === c.severity && proofOf(f) === c.proof)
      .map((f) => String(f.id ?? ""));
    if (ids.length) out.push({ rule: c.rule, cap: c.cap, finding_ids: ids });
  }
  return out;
}

function computeRating(findings: ScoreFinding[], limited: boolean): { rating: number; raw: number; comps: ClassPenalty[]; caps: Array<{ rule: string; cap: number; finding_ids: string[] }> } {
  const units = buildUnits(findings);
  const comps = components(units);
  const penaltySum = comps.reduce((n, c) => n + c.class_penalty, 0);
  const raw = Math.max(0, Math.min(100, halfUp(100 - penaltySum)));
  const caps = capsFor(findings);
  let rating = raw;
  for (const c of caps) rating = Math.min(rating, c.cap);
  if (limited) rating = Math.min(rating, LIMITED_CAP);
  return { rating, raw, comps, caps };
}

export interface ExposureScoreInput {
  findings: ScoreFinding[];
  coverage?: CoverageSignals | null;
}

/** Compute the exposure rating from findings + server-recorded coverage signals. */
export function exposureScore(input: ExposureScoreInput): ExposureScoreResult {
  const findings = Array.isArray(input.findings) ? input.findings : [];
  const cov = input.coverage ?? null;
  const notRated: ScoreReason[] = [];
  const limited: ScoreReason[] = [];

  if (!cov) {
    notRated.push({ code: "no_coverage_signals", text: "No server-recorded coverage signals for this campaign: it cannot be rated." });
  } else {
    if (cov.status !== "completed") {
      notRated.push({ code: "not_completed", text: `The campaign did not complete (status: ${cov.status}).` });
    }
    if (cov.campaign_kind === "retest") {
      notRated.push({ code: "retest", text: "A retest checks findings again; it is not rated as an assessment." });
    }
    if (!cov.measured_duration_seconds || cov.measured_duration_seconds <= 0) {
      notRated.push({ code: "no_measured_duration", text: "No server-measured duration." });
    }
    if (cov.agents.length === 0 && cov.commands_executed === 0) {
      notRated.push({ code: "no_activity_observed", text: "No agent and no tool command were observed by the server." });
    }
    if (!verifyCoverageDigest(cov)) {
      notRated.push({ code: "signals_modified", text: "The coverage signals were modified after finalization (digest mismatch): no rating." });
    }
    const sev = cov.launch_restrictions?.severity ?? "";
    if (sev && !NO_SEVERITY_FILTER.has(sev.toLowerCase())) {
      notRated.push({ code: "severity_filter", text: `Severity filter applied at launch (SEVERITY=${sev}): no rating.` });
    }
    if (cov.launch_restrictions?.exclude) {
      limited.push({ code: "attack_exclusions", text: `${cov.launch_restrictions.exclude} attack class(es) excluded at launch: excluded attacks are not reported.` });
    }
    if ((cov.launch_restrictions?.noise ?? "").toLowerCase() && REDUCED_NOISE.has((cov.launch_restrictions?.noise ?? "").toLowerCase())) {
      limited.push({ code: "reduced_mode", text: `Reduced test mode applied at launch (NOISE=${cov.launch_restrictions?.noise}): only passive tools were allowed.` });
    }
    if (cov.campaign_kind === "short") limited.push({ code: "short_campaign", text: "Declared as a short campaign." });
    if (cov.measured_duration_seconds !== null && cov.measured_duration_seconds > 0 && cov.measured_duration_seconds < MIN_DURATION_SECONDS) {
      limited.push({ code: "short_duration", text: `Measured duration ${Math.round(cov.measured_duration_seconds / 60)} min, under ${MIN_DURATION_SECONDS / 60} min.` });
    }
    if (cov.agents.length < MIN_AGENTS) limited.push({ code: "few_agents", text: `${cov.agents.length} agent(s) dispatched, under ${MIN_AGENTS}.` });
    if (cov.assets.length < MIN_ASSETS) limited.push({ code: "no_assets", text: "No asset registered." });
    if (cov.commands_executed < MIN_COMMANDS) limited.push({ code: "few_commands", text: `${cov.commands_executed} tool command(s) executed, under ${MIN_COMMANDS}.` });
  }

  const counted = findings.filter((f) => !isExcludedFinding(f));
  const status: ExposureScoreResult["status"] = notRated.length ? "not_rated" : limited.length ? "limited" : "rated";
  const covOut = cov
    ? {
        campaign_kind: cov.campaign_kind,
        status: cov.status,
        measured_duration_seconds: cov.measured_duration_seconds,
        agents: cov.agents.length,
        assets: cov.assets.length,
        commands_executed: cov.commands_executed,
        digest_ok: verifyCoverageDigest(cov),
      }
    : null;

  if (status === "not_rated") {
    return {
      schema: "blitzstrike-exposure-score/1",
      methodology_version: "blitzstrike-exposure-score/1",
      status,
      rating: null,
      grade: null,
      status_reasons: [...notRated, ...limited],
      penalty_sum: null,
      class_penalties: [],
      top_classes: [],
      caps_applied: [],
      next_cap_level: null,
      counts: { findings: findings.length, counted: counted.length, excluded: findings.length - counted.length, units: 0 },
      coverage: covOut,
      notes: [
        "Not rated: the status gate refused a number (see status_reasons).",
        "An exposure rating covers what this campaign found in its tested scope only — it is not a security level, compliance statement or probability of breach.",
      ],
    };
  }

  const { rating, raw, comps, caps } = computeRating(findings, status === "limited");
  const penaltySum = round2(comps.reduce((n, c) => n + c.class_penalty, 0));
  const topClasses = comps.slice(0, 3).map((c) => ({
    weakness_class: c.weakness_class,
    penalty: c.class_penalty,
    share: penaltySum > 0 ? round2(c.class_penalty / penaltySum) : 0,
  }));

  // What holds the rating where it is and what would move it.
  let next: ExposureScoreResult["next_cap_level"] = null;
  const binding = caps.filter((c) => c.cap === rating && c.cap < raw);
  if (binding.length) {
    const gone = new Set(binding.flatMap((c) => c.finding_ids));
    const rest = findings.filter((f) => !gone.has(String(f.id ?? "")));
    const restScore = computeRating(rest, status === "limited");
    next = {
      rule: binding[0].rule,
      cap: binding[0].cap,
      finding_ids: [...gone],
      score_without: restScore.rating,
      text: `Capped at ${binding[0].cap} while ${gone.size} ${binding[0].rule.replace(/_/g, " ")} finding(s) remain open; without them the same rules would give ${restScore.rating}.`,
    };
  } else if (status === "limited" && rating === LIMITED_CAP && raw > LIMITED_CAP) {
    next = {
      rule: "limited_coverage",
      cap: LIMITED_CAP,
      finding_ids: [],
      score_without: null,
      text: `Capped at ${LIMITED_CAP} because the test was limited: a completed full campaign that meets the coverage floor removes this cap.`,
    };
  } else if (rating < 100) {
    next = {
      rule: "penalty_sum",
      cap: 0,
      finding_ids: [],
      score_without: null,
      text: `The penalty sum of the weakness classes sets the rating (penalty sum ${penaltySum}).`,
    };
  }

  return {
    schema: "blitzstrike-exposure-score/1",
    methodology_version: "blitzstrike-exposure-score/1",
    status,
    rating,
    grade: gradeOf(rating),
    status_reasons: [...notRated, ...limited],
    penalty_sum: penaltySum,
    class_penalties: comps.map((c) => ({ ...c })),
    top_classes: topClasses,
    caps_applied: caps,
    next_cap_level: next,
    counts: {
      findings: findings.length,
      counted: counted.length,
      excluded: findings.length - counted.length,
      units: buildUnits(findings).size,
    },
    coverage: covOut,
    notes: [
      "Weights and caps are expert-set product rules, not scientifically validated; the score normalises reported severity/proof, it does not re-verify it.",
      "A rating of 100 means no weakness was found in the tested scope — never a proof of absence.",
      "Findings marked false_positive / rejected / out_of_scope are counted nowhere; informational findings weigh nothing.",
    ],
  };
}
