/** Attack paths — causal chains between findings, declared links and the
 *  "fix first" ranking.
 *
 *  A finding is rarely the whole story: one finding's output (a token, a
 *  credential, an access) enables the next. This module makes that causal
 *  structure explicit and deterministic:
 *
 *    - a finding may DECLARE which earlier findings it was enabled by
 *      (`enabled_by`), and optionally its proof class;
 *    - the declaration is VALIDATED (unknown / self / forward-in-time / cycle
 *      are rejected, a withdrawn producer invalidates the link) — a rejected
 *      declaration is never a path edge;
 *    - paths are assembled from the accepted edges and labelled by the weakest
 *      step: every step qualified => evidence_backed, otherwise possible;
 *    - fix_first ranks the findings whose remediation interrupts the most
 *      paths (greedy, no double count) — a remediation priority, not a proof.
 */
import type { Finding } from "./finding.js";
import { proofOf } from "./exposure-score.js";

export type ProofClass =
  | "observed_in_artefact"
  | "identified_live"
  | "confirmed_lab"
  | "consequence_demonstrated";

export const PROOF_CLASSES: ProofClass[] = [
  "observed_in_artefact",
  "identified_live",
  "confirmed_lab",
  "consequence_demonstrated",
];

/** Proof classes strong enough to support an evidence-backed step. */
const QUALIFIED: ProofClass[] = ["identified_live", "confirmed_lab", "consequence_demonstrated"];

export type LinkState = "accepted" | "rejected" | "invalidated";

export interface LinkVerdict {
  /** producer finding id (the enabling finding) */
  from: string;
  /** consumer finding id (the finding that declared enabled_by) */
  to: string;
  state: LinkState;
  reason?: string;
}

export interface AttackPathStep {
  finding_id: string;
  title: string;
  severity: string;
  proof_class: ProofClass | null;
}

export interface AttackPath {
  id: string;
  finding_ids: string[];
  proof: "evidence_backed" | "possible";
  weakest_step: string;
  steps: AttackPathStep[];
}

export interface FixFirstItem {
  finding_id: string;
  title: string;
  severity: string;
  proof: string;
  weight: number;
  paths_interrupted: number;
}

export interface AttackPathReport {
  links: LinkVerdict[];
  paths: AttackPath[];
  fix_first: FixFirstItem[];
  counts: {
    findings: number;
    declared_links: number;
    accepted: number;
    rejected: number;
    invalidated: number;
    paths: number;
    evidence_backed_paths: number;
  };
}

function idOf(f: Finding): string {
  return String(f.id ?? "");
}

const badStatuses = new Set(["false_positive", "rejected", "out_of_scope"]);

/** A finding's proof class: the declared one, else derived from a performed live validation. */
export function proofClassOf(f: Finding): ProofClass | null {
  const declared = (f as Finding & { proof_class?: string }).proof_class;
  if (declared && (PROOF_CLASSES as string[]).includes(declared)) return declared as ProofClass;
  if (f.status === "confirmed" && f.validation?.performed) return "identified_live";
  return null;
}

/** Validate every declared `enabled_by` link against the finding set. */
export function validateDeclaredLinks(findings: Finding[]): LinkVerdict[] {
  const byId = new Map<string, Finding>();
  for (const f of findings) byId.set(idOf(f), f);
  const out: LinkVerdict[] = [];
  const edges: Array<{ from: string; to: string }> = [];

  for (const consumer of findings) {
    const refs = (consumer as Finding & { enabled_by?: string[] }).enabled_by ?? [];
    for (const ref of refs) {
      const from = String(ref);
      const to = idOf(consumer);
      const producer = byId.get(from);
      let state: LinkState = "accepted";
      let reason: string | undefined;

      if (from === to) {
        state = "rejected"; reason = "self-reference";
      } else if (!producer) {
        state = "rejected"; reason = "unknown finding";
      } else if (producer.status && badStatuses.has(producer.status)) {
        state = "invalidated"; reason = `producer is ${producer.status}`;
      } else if (consumer.status && badStatuses.has(consumer.status)) {
        state = "invalidated"; reason = `consumer is ${consumer.status}`;
      } else if (producer.timestamps?.created && consumer.timestamps?.created && producer.timestamps.created > consumer.timestamps.created) {
        state = "rejected"; reason = "forward in time (producer created after consumer)";
      }

      if (state === "accepted") edges.push({ from, to });
      out.push({ from, to, state, ...(reason ? { reason } : {}) });
    }
  }

  // Cycle detection over the accepted edges (a cycle can never be a causal path).
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    const arr = adj.get(e.from) ?? [];
    arr.push(e.to);
    adj.set(e.from, arr);
  }
  const reaches = (a: string, b: string): boolean => {
    const seen = new Set<string>();
    const stack = [a];
    while (stack.length) {
      const cur = stack.pop() as string;
      if (cur === b) return true;
      if (seen.has(cur)) continue;
      seen.add(cur);
      for (const nx of adj.get(cur) ?? []) stack.push(nx);
    }
    return false;
  };
  for (const v of out) {
    if (v.state === "accepted" && reaches(v.to, v.from)) {
      v.state = "rejected";
      v.reason = "cycle";
    }
  }
  return out;
}

/** Build the attack-path graph from the accepted links. */
export function buildAttackPaths(findings: Finding[]): AttackPath[] {
  const verdicts = validateDeclaredLinks(findings);
  const byId = new Map<string, Finding>();
  for (const f of findings) byId.set(idOf(f), f);
  const next = new Map<string, string[]>();
  for (const v of verdicts) {
    if (v.state !== "accepted") continue;
    const arr = next.get(v.from) ?? [];
    if (!arr.includes(v.to)) arr.push(v.to);
    next.set(v.from, arr);
  }

  const paths: AttackPath[] = [];
  const seen = new Set<string>();
  const MAX_PATHS = 100;
  const MAX_DEPTH = 8;

  const walk = (chain: string[]): void => {
    if (paths.length >= MAX_PATHS) return;
    const last = chain[chain.length - 1];
    const kids = (next.get(last) ?? []).filter((k) => !chain.includes(k));
    if (kids.length === 0) {
      if (chain.length >= 2) {
        const key = chain.join(">");
        if (!seen.has(key)) {
          seen.add(key);
          const steps: AttackPathStep[] = chain.map((id) => {
            const f = byId.get(id);
            const pc = f ? proofClassOf(f) : null;
            return {
              finding_id: id,
              title: f?.title ?? "(missing finding)",
              severity: f?.classification?.severity ?? "informational",
              proof_class: pc,
            };
          });
          const weakest = steps.find((s) => !s.proof_class || !QUALIFIED.includes(s.proof_class));
          paths.push({
            id: `AP-${paths.length + 1}`,
            finding_ids: [...chain],
            proof: weakest ? "possible" : "evidence_backed",
            weakest_step: weakest ? weakest.finding_id : "",
            steps,
          });
        }
      }
      return;
    }
    if (chain.length >= MAX_DEPTH) return;
    for (const k of kids) walk([...chain, k]);
  };

  const hasIncoming = new Set<string>();
  for (const v of verdicts) if (v.state === "accepted") hasIncoming.add(v.to);
  const roots = findings.map(idOf).filter((id) => !hasIncoming.has(id) && (next.get(id) ?? []).length > 0);
  for (const r of roots) walk([r]);
  return paths;
}

/** Rank findings by how much remediation interrupts paths; ties by severity × proof. */
export function fixFirst(findings: Finding[], paths: AttackPath[]): FixFirstItem[] {
  const byId = new Map<string, Finding>();
  for (const f of findings) byId.set(idOf(f), f);
  const items: FixFirstItem[] = [];
  for (const f of findings) {
    if (badStatuses.has(f.status ?? "")) continue;
    const id = idOf(f);
    const sev = f.classification?.severity ?? "informational";
    const base = sev === "critical" ? 30 : sev === "high" ? 15 : sev === "medium" ? 5 : sev === "low" ? 2 : 0;
    const pf = proofOf(f);
    const weight = base * (pf === "exploited" ? 1 : pf === "confirmed" ? 0.8 : 0.5);
    const interrupted = paths.filter((p) => p.finding_ids.includes(id)).length;
    items.push({ finding_id: id, title: f.title ?? "", severity: sev, proof: pf, weight: Math.round(weight * 100) / 100, paths_interrupted: interrupted });
  }
  items.sort((a, b) => b.paths_interrupted - a.paths_interrupted || b.weight - a.weight || a.finding_id.localeCompare(b.finding_id));
  return items;
}

/** Full report: validated links + paths + fix-first ranking. */
export function attackPathReport(findings: Finding[]): AttackPathReport {
  const links = validateDeclaredLinks(findings);
  const paths = buildAttackPaths(findings);
  const fixFirstItems = fixFirst(findings, paths);
  return {
    links,
    paths,
    fix_first: fixFirstItems,
    counts: {
      findings: findings.length,
      declared_links: links.length,
      accepted: links.filter((l) => l.state === "accepted").length,
      rejected: links.filter((l) => l.state === "rejected").length,
      invalidated: links.filter((l) => l.state === "invalidated").length,
      paths: paths.length,
      evidence_backed_paths: paths.filter((p) => p.proof === "evidence_backed").length,
    },
  };
}
