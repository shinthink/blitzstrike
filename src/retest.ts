/** Retest verdicts — compare a retest campaign against the base campaign's
 *  findings and label every finding deterministically.
 *
 *  A retest is not a new assessment: each base finding gets one verdict:
 *    still_present / regressed  a retest finding matches it (regressed when the
 *                               base finding was declared fixed);
 *    fixed                      no retest finding matches it — its label is
 *                               "Not reproduced at retest": the retest did not
 *                               reproduce it, which is NOT a proof that it is
 *                               resolved (no negative control is recorded);
 *    new                        a retest finding that matches no base finding.
 */
import type { Finding } from "./finding.js";

export type RetestVerdict = "still_present" | "regressed" | "fixed" | "new";

export interface RetestVerdictEntry {
  base_finding_id: string;
  verdict: RetestVerdict;
  label: string;
  matched_finding_id?: string;
}

export interface RetestComparison {
  schema: "blitzstrike-retest/1";
  verdicts: RetestVerdictEntry[];
  new_findings: Array<{ finding_id: string; title: string }>;
  counts: Record<RetestVerdict, number>;
  notes: string[];
}

const VERDICT_LABEL: Record<RetestVerdict, string> = {
  still_present: "Still present at retest",
  regressed: "Regressed at retest (base finding was declared fixed)",
  fixed: "Not reproduced at retest",
  new: "New at retest",
};

function normCwe(cwe?: string): string {
  return (cwe ?? "").toUpperCase().replace(/^CWE-?/, "").trim();
}

function signature(f: Finding): string[] {
  const out: string[] = [];
  const cwe = normCwe(f.classification?.cwe);
  const where = (f.target?.endpoint || f.target?.path || "").toLowerCase();
  if (cwe && where) out.push(`${cwe}|${where}`);
  const title = (f.title ?? "").toLowerCase().trim();
  if (title) out.push(`t:${title}`);
  return out;
}

/** Does a retest finding match a base finding (same CWE + location, or same title)? */
export function retestMatch(base: Finding, retest: Finding): boolean {
  const a = signature(base);
  const b = signature(retest);
  if (!a.length || !b.length) return false;
  return a.some((s) => b.includes(s));
}

/** Compare a retest campaign's findings to the base findings. */
export function retestVerdicts(baseFindings: Finding[], retestFindings: Finding[]): RetestComparison {
  const verdicts: RetestVerdictEntry[] = [];
  const matchedRetest = new Set<string>();

  for (const base of baseFindings) {
    const match = retestFindings.find((r) => retestMatch(base, r));
    const baseId = String(base.id ?? "");
    if (match) {
      matchedRetest.add(String(match.id ?? ""));
      const regressed = (base.status ?? "") === "fixed";
      const verdict: RetestVerdict = regressed ? "regressed" : "still_present";
      verdicts.push({ base_finding_id: baseId, verdict, label: VERDICT_LABEL[verdict], matched_finding_id: String(match.id ?? "") });
    } else {
      verdicts.push({ base_finding_id: baseId, verdict: "fixed", label: VERDICT_LABEL.fixed });
    }
  }

  const newFindings = retestFindings
    .filter((r) => !matchedRetest.has(String(r.id ?? "")))
    .map((r) => ({ finding_id: String(r.id ?? ""), title: r.title ?? "" }));

  const counts: Record<RetestVerdict, number> = { still_present: 0, regressed: 0, fixed: 0, new: newFindings.length };
  for (const v of verdicts) counts[v.verdict] += 1;

  return {
    schema: "blitzstrike-retest/1",
    verdicts,
    new_findings: newFindings,
    counts,
    notes: [
      "\"Not reproduced at retest\" is NOT a proof of resolution: the retest did not reproduce it, no negative control is recorded — a new full campaign confirms it.",
      "A retest checks selected findings again; it is not rated as an assessment.",
    ],
  };
}
