/** Framework technical assessment — what one campaign's evidence says about
 *  selected controls of ISO/IEC 27001:2022 Annex A, GDPR art. 32, NIS2 art.
 *  21(2) and AI Act art. 15.
 *
 *  Not a compliance or audit opinion: no percentage, no grade, no "compliant".
 *  Each control gets EXACTLY ONE of four states:
 *
 *    weakness_observed              at least one counted finding maps to it;
 *    none_observed_in_tested_scope  no such finding AND every weakness class the
 *                                   control covers was tested by this campaign;
 *    not_tested                     otherwise (coverage not recorded);
 *    not_technically_assessable     the control is organisational / legal.
 *
 *  "No weakness observed in the tested scope" is NOT a proof of absence.
 */
import { weaknessClassOf } from "./exposure-score.js";

export type FrameworkId = "iso27001" | "gdpr_32" | "nis2_21" | "ai_act_15";
export type ControlState =
  | "weakness_observed"
  | "none_observed_in_tested_scope"
  | "not_tested"
  | "not_technically_assessable";

export const CONTROL_STATES: ControlState[] = [
  "weakness_observed",
  "none_observed_in_tested_scope",
  "not_tested",
  "not_technically_assessable",
];

export const STATE_LABEL: Record<ControlState, string> = {
  weakness_observed: "Weakness observed",
  none_observed_in_tested_scope: "No weakness observed in the tested scope",
  not_tested: "Not tested by this campaign",
  not_technically_assessable: "Not assessable by a technical test",
};

export const FRAMEWORK_NAMES: Record<FrameworkId, string> = {
  iso27001: "ISO/IEC 27001:2022 Annex A",
  gdpr_32: "GDPR art. 32",
  nis2_21: "NIS2 art. 21(2)",
  ai_act_15: "AI Act art. 15",
};

interface ControlDef {
  framework: FrameworkId;
  id: string;
  name: string;
  technical: boolean;
  cwes: string[];
}

const ISO_APP: Array<[string, string, string[]]> = [
  ["A.8.2", "Privileged access rights", ["862", "639", "915"]],
  ["A.8.5", "Secure authentication", ["287", "306", "347", "640", "798", "352"]],
  ["A.8.8", "Management of technical vulnerabilities", ["693"]],
  ["A.8.9", "Configuration management", ["78", "94"]],
  ["A.8.11", "Data masking", ["200"]],
  ["A.8.12", "Data leakage prevention", ["22", "434", "98"]],
  ["A.8.20", "Networks security", ["918", "601", "942"]],
  ["A.8.24", "Use of cryptography", ["319", "327"]],
  ["A.8.26", "Application security requirements", ["79", "89", "611", "502", "1336", "1321", "90", "93", "643", "644"]],
];
const ISO_ORG: Array<[string, string]> = [
  ["A.5.1", "Policies for information security"],
  ["A.5.15", "Access control"],
  ["A.5.24", "Information security incident management planning and preparation"],
  ["A.5.29", "Information security during disruption"],
  ["A.5.30", "ICT readiness for business continuity"],
  ["A.6.3", "Information security awareness, education and training"],
];

const CONTROLS: ControlDef[] = [
  ...ISO_APP.map(([id, name, cwes]) => ({ framework: "iso27001" as FrameworkId, id, name, technical: true, cwes })),
  ...ISO_ORG.map(([id, name]) => ({ framework: "iso27001" as FrameworkId, id, name, technical: false, cwes: [] })),

  { framework: "gdpr_32", id: "32(1)(a)", name: "Encryption and pseudonymisation", technical: true, cwes: ["319", "327"] },
  {
    framework: "gdpr_32", id: "32(1)(b)", name: "Confidentiality, integrity and availability of processing",
    technical: true,
    cwes: ["79", "89", "22", "200", "918", "502", "611", "94", "78", "1336", "434", "639", "862", "352", "601", "942", "1321", "90", "93", "643", "644"],
  },
  { framework: "gdpr_32", id: "32(1)(c)", name: "Ability to restore availability after an incident", technical: false, cwes: [] },
  { framework: "gdpr_32", id: "32(1)(d)", name: "Regular testing and evaluation of effectiveness", technical: false, cwes: [] },

  { framework: "nis2_21", id: "21(2)(a)", name: "Risk analysis and information-system security policies", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(b)", name: "Incident handling", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(c)", name: "Business continuity, backup management, crisis management", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(d)", name: "Supply chain security", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(e)", name: "Security in acquisition, development and maintenance", technical: true, cwes: ["78", "94", "89", "79", "502", "1336", "611"] },
  { framework: "nis2_21", id: "21(2)(f)", name: "Assessing effectiveness of risk-management measures", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(g)", name: "Basic cyber hygiene practices and cybersecurity training", technical: false, cwes: [] },
  { framework: "nis2_21", id: "21(2)(h)", name: "Cryptography and encryption policies", technical: true, cwes: ["319", "327"] },
  { framework: "nis2_21", id: "21(2)(i)", name: "Access control policies and asset management", technical: true, cwes: ["639", "862", "915"] },
  { framework: "nis2_21", id: "21(2)(j)", name: "Multi-factor authentication, continuous authentication, secured communications", technical: true, cwes: ["287", "306", "347", "640"] },

  { framework: "ai_act_15", id: "15(1)", name: "Accuracy", technical: false, cwes: [] },
  { framework: "ai_act_15", id: "15(2)", name: "Robustness", technical: false, cwes: [] },
  { framework: "ai_act_15", id: "15(3)", name: "Cybersecurity", technical: true, cwes: ["79", "89", "918", "94", "78", "502", "611"] },
];

export interface ControlAssessment {
  framework: FrameworkId;
  id: string;
  name: string;
  technical: boolean;
  state: ControlState;
  state_label: string;
  finding_ids: string[];
  classes: string[];
  untested_classes: string[];
}

export interface FrameworkBlock {
  id: FrameworkId;
  name: string;
  controls: ControlAssessment[];
  counts: Record<ControlState, number>;
}

export interface FrameworkAssessmentResult {
  schema: "blitzstrike-framework-assessment/1";
  frameworks: FrameworkBlock[];
  tested_classes: string[];
  disclaimer: string;
}

const DISCLAIMER =
  "Technical findings relevant to these frameworks, from one campaign in its tested scope. This is not an audit, " +
  "a certification or a legal opinion: 'No weakness observed in the tested scope' is not a proof of absence, and " +
  "organisational measures are not assessed.";

interface FindingLike {
  id?: string;
  classification?: { cwe?: string };
}

function normCwe(cwe?: string): string {
  return (cwe ?? "").toUpperCase().replace(/^CWE-?/, "").trim();
}

/** Assess every control of the four focus frameworks from this campaign's findings + tested classes. */
export function frameworkAssessment(input: { findings?: FindingLike[]; tested_classes?: string[] }): FrameworkAssessmentResult {
  const findings = input.findings ?? [];
  const tested = (input.tested_classes ?? []).map((c) => c.toLowerCase()).filter(Boolean);
  const testedSet = new Set(tested);

  const assess = (c: ControlDef): ControlAssessment => {
    const classes = [...new Set(c.cwes.map((cwe) => weaknessClassOf({ classification: { cwe } })))].sort();
    if (!c.technical) {
      return { framework: c.framework, id: c.id, name: c.name, technical: false, state: "not_technically_assessable", state_label: STATE_LABEL.not_technically_assessable, finding_ids: [], classes, untested_classes: [] };
    }
    const ids = findings
      .filter((f) => c.cwes.includes(normCwe(f.classification?.cwe)))
      .map((f) => String(f.id ?? ""));
    if (ids.length) {
      return { framework: c.framework, id: c.id, name: c.name, technical: true, state: "weakness_observed", state_label: STATE_LABEL.weakness_observed, finding_ids: ids, classes, untested_classes: [] };
    }
    const untested = classes.filter((cl) => !testedSet.has(cl.toLowerCase()));
    const state: ControlState = classes.length > 0 && untested.length === 0 ? "none_observed_in_tested_scope" : "not_tested";
    return { framework: c.framework, id: c.id, name: c.name, technical: true, state, state_label: STATE_LABEL[state], finding_ids: [], classes, untested_classes: untested };
  };

  const assessed = CONTROLS.map(assess);
  const order: FrameworkId[] = ["iso27001", "gdpr_32", "nis2_21", "ai_act_15"];
  const frameworks: FrameworkBlock[] = order.map((fid) => {
    const controls = assessed.filter((c) => c.framework === fid);
    const counts = Object.fromEntries(CONTROL_STATES.map((s) => [s, 0])) as Record<ControlState, number>;
    for (const c of controls) counts[c.state] += 1;
    return { id: fid, name: FRAMEWORK_NAMES[fid], controls, counts };
  });

  return { schema: "blitzstrike-framework-assessment/1", frameworks, tested_classes: tested, disclaimer: DISCLAIMER };
}
