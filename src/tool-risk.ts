/** Tool risk classification — the action class of every Blitz tool.
 *
 *  Two layers, mirroring the AutoGate idea:
 *    1. a curated override table for the tools that touch a target (accurate,
 *       reviewable, deterministic);
 *    2. a name-verb classifier for anything new (`inferToolAction`): split the
 *       name into words (camelCase / snake_case) and map the verb to an action
 *       class; anything unrecognised stays `read` and must be added to the
 *       override table when a new target-facing tool is registered.
 *
 *  Action classes line up with `constraints.ts` (probe / scan / enumerate /
 *  exploit / write / upload / exfiltrate / dos / brute_force / credential_use /
 *  social_eng) plus `read` for local, non-target analysis. "Actionful" classes
 *  are the ones that can change state on the target — the action journal
 *  (action-journal.ts) and, later, the policy gate use this classification.
 */

export type ActionClass =
  | "read"
  | "probe"
  | "scan"
  | "enumerate"
  | "exploit"
  | "write"
  | "upload"
  | "exfiltrate"
  | "dos"
  | "brute_force"
  | "credential_use"
  | "social_eng";

export type RiskClass = "read_only" | "active" | "state_changing";

/** Classes that can change state on the target — journal-gated. */
export const ACTIONFUL_ACTIONS: ReadonlySet<ActionClass> = new Set<ActionClass>([
  "exploit",
  "write",
  "upload",
  "dos",
  "brute_force",
  "credential_use",
  "social_eng",
]);

/** Curated: tools that touch a target, mapped to the constraint action they are. */
export const TOOL_ACTION_OVERRIDES: Readonly<Record<string, ActionClass>> = {
  // exploit — deliver a payload / prove an exploit on the live target
  strike_verify: "exploit",
  blind_sqli_confirm: "exploit",
  blind_sqli_extract: "exploit",
  smuggling_test: "exploit",
  proto_pollution_probe: "exploit",
  race_test: "exploit",
  jwt_forge: "exploit",
  cve_verify: "exploit",
  run_catalog_tool: "exploit",
  run_engagement: "exploit",
  run_autonomous: "exploit",
  // write / credential use — session or state changes
  browser_agent: "write",
  drive_devtools: "write",
  auth_login: "credential_use",
  // scan — broad target enumeration / vulnerability scanning
  active_scan: "scan",
  live_recon: "scan",
  nuclei_scan: "scan",
  asset_discovery: "scan",
  broken_link_scan: "scan",
  fofa_search: "scan",
  // probe — a single request / check against the target
  blind_oracle: "probe",
  verify_file_read: "probe",
  cache_gap: "probe",
  param_surface: "probe",
  param_precedence: "probe",
  screenshot: "probe",
  target_health: "probe",
  browser_validate: "probe",
  validate_leaked_key: "probe",
  // local source scanners whose NAME contains a risky verb — they never touch a target
  blitz_scan: "read",
  blitz_file: "read",
  complex_scan: "read",
  route_scan: "read",
  incremental_scan: "read",
  variant_scan: "read",
  scan_variants: "read",
  scan_git_history: "read",
  scan_leaked_source: "read",
  sibling_scan: "read",
  review_harness: "read",
  eagle_eye: "read",
  eagle_eye2: "read",
  eagle_grep: "read",
  enrich_scan: "read",
  fuzzer_payloads: "read",
  payload_lookup: "read",
  auto_poc: "read",
  // local bookkeeping / lookups whose NAME contains a risky verb — never target-facing
  blind_sqli: "read",
  sqli_types: "read",
  sqli_diagnosis: "read",
  finding_create: "read",
  check_update: "read",
  scope_check: "read",
  check_mcp: "read",
  constraint_check: "read",
  resolve_check: "read",
  verify_evidence: "read",
  taint_scan: "read",
  // 2.4.203 local helpers (no network) + replay + MCP audit
  audit_verify: "read",
  refute_check: "read",
  response_scan: "read",
  replay_verify: "exploit",
  mcp_audit: "probe",
};

const EXPLOIT_WORDS = new Set([
  "exploit", "exploits", "inject", "injection", "rce", "smuggle", "smuggling",
  "pollution", "pollute", "deserialize", "deserialization", "forge", "ssrf", "sqli", "xss", "ssti",
  "xxe", "lfi", "shell", "exec", "execute", "pwn",
]);
const SCAN_WORDS = new Set(["scan", "scanner", "recon", "reconnaissance", "discover", "discovery", "enumerate", "enum", "crawl", "fuzz"]);
const PROBE_WORDS = new Set(["probe", "check", "health", "fetch", "test", "verify", "validate", "screenshot", "fingerprint"]);
const WRITE_WORDS = new Set(["write", "upload", "submit", "create", "update", "modify", "delete", "remove", "click", "type"]);
const BRUTE_WORDS = new Set(["brute", "bruteforce", "spray"]);
const DOS_WORDS = new Set(["dos", "flood", "bomb", "stress"]);
const CRED_WORDS = new Set(["login", "auth", "authenticate", "credential", "credentials"]);

function words(text: string): string[] {
  const split = text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase();
  return split.split(/[^a-z0-9]+/).filter(Boolean);
}

/**
 * Name-verb classifier for a tool that has no curated override. Conservative:
 * any exploit/write/credential word wins over a read verb.
 */
export function inferToolAction(name: string): ActionClass {
  const nameWords = words(name);
  if (nameWords.some((w) => DOS_WORDS.has(w))) return "dos";
  if (nameWords.some((w) => BRUTE_WORDS.has(w))) return "brute_force";
  if (nameWords.some((w) => EXPLOIT_WORDS.has(w))) return "exploit";
  if (nameWords.includes("upload")) return "upload";
  if (nameWords.some((w) => CRED_WORDS.has(w))) return "credential_use";
  if (nameWords.some((w) => WRITE_WORDS.has(w))) return "write";
  if (nameWords.some((w) => SCAN_WORDS.has(w))) return "scan";
  if (nameWords.some((w) => PROBE_WORDS.has(w))) return "probe";
  return "read";
}

export interface ToolRisk {
  action: ActionClass;
  actionful: boolean;
  risk: RiskClass;
  source: "override" | "inferred";
}

export function classifyTool(name: string): ToolRisk {
  const override = TOOL_ACTION_OVERRIDES[name];
  const action: ActionClass = override ?? inferToolAction(name);
  const actionful = ACTIONFUL_ACTIONS.has(action);
  const risk: RiskClass = actionful ? "state_changing" : action === "read" ? "read_only" : "active";
  return { action, actionful, risk, source: override ? "override" : "inferred" };
}

/** Should this tool be journal-gated (may change target state)? */
export function isActionfulTool(name: string): boolean {
  return classifyTool(name).actionful;
}
