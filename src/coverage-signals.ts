/** Coverage signals — the server-recorded activity facts a campaign's exposure
 *  rating is gated on (see exposure-score.ts).
 *
 *  A rating that can be declared by the tester is not a measurement. These
 *  signals are recorded by the server while the engagement runs (session start,
 *  every tool call, the agents/assets the caller registers, the launch
 *  restrictions) and are never reconstructed from the findings.
 *
 *  The floor is deliberately a floor of PRESENCE/VOLUME signals — it cannot
 *  prove every test of a class was run; it only refuses to rate an engagement
 *  that plainly did not happen.
 */
import { sha256 } from "./evidence.js";

export type CampaignKind = "full" | "retest" | "short";
export const CAMPAIGN_KINDS: CampaignKind[] = ["full", "retest", "short"];

export interface LaunchRestrictions {
  /** Severity filter applied at launch (anything below critical => NOT rated). */
  severity?: string;
  /** Number of attack classes excluded at launch (=> limited test). */
  exclude?: number;
  /** Noise level: "stealth" => limited test (only passive tools allowed). */
  noise?: string;
}

export interface CoverageSignals {
  schema: "blitzstrike-coverage-signals/1";
  target: string;
  campaign_kind: CampaignKind;
  status: "running" | "completed";
  started_at: string;
  finalized_at: string | null;
  measured_duration_seconds: number | null;
  /** Agent/sub-agent names the engagement actually dispatched (unique). */
  agents: string[];
  /** Assets discovered/registered (hosts, endpoints). */
  assets: string[];
  /** Tool calls the MCP server handled since the campaign started. */
  commands_executed: number;
  launch_restrictions: LaunchRestrictions;
  /** sha256 over the signal body, written at finalize (naive tamper detect). */
  digest: string | null;
}

/** Coverage floors a rated campaign must reach (presence + volume signals). */
export const MIN_DURATION_SECONDS = 1800;
export const MIN_AGENTS = 2;
export const MIN_ASSETS = 1;
export const MIN_COMMANDS = 10;

/** A severity filter at "critical" (or none) filters nothing. */
export const NO_SEVERITY_FILTER = new Set(["", "none", "critical"]);
export const REDUCED_NOISE = new Set(["stealth"]);

let campaign: CoverageSignals | null = null;

function nowIso(now?: Date): string {
  return (now ?? new Date()).toISOString();
}

function coreOf(sig: CoverageSignals): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(sig)) {
    if (k !== "digest") out[k] = v;
  }
  return out;
}

/** Start (or restart) the campaign signal record. */
export function startCampaign(input: { target: string; kind?: CampaignKind; started_at?: string }): CoverageSignals {
  const kind: CampaignKind = input.kind && CAMPAIGN_KINDS.includes(input.kind) ? input.kind : "full";
  campaign = {
    schema: "blitzstrike-coverage-signals/1",
    target: input.target,
    campaign_kind: kind,
    status: "running",
    started_at: input.started_at ?? nowIso(),
    finalized_at: null,
    measured_duration_seconds: null,
    agents: [],
    assets: [],
    commands_executed: 0,
    launch_restrictions: {},
    digest: null,
  };
  return campaign;
}

export function getCoverageSignals(): CoverageSignals | null {
  return campaign ? { ...campaign, agents: [...campaign.agents], assets: [...campaign.assets] } : null;
}

/** Count one tool call. No-op before a campaign has started. */
export function noteCommand(): void {
  if (campaign) campaign.commands_executed += 1;
}

export function noteAgent(name: string): void {
  if (!campaign) return;
  const n = name.trim();
  if (n && !campaign.agents.includes(n)) campaign.agents.push(n);
}

export function noteAsset(ref: string): void {
  if (!campaign) return;
  const n = ref.trim();
  if (n && !campaign.assets.includes(n)) campaign.assets.push(n);
}

export function setLaunchRestrictions(patch: Partial<LaunchRestrictions>): void {
  if (!campaign) return;
  campaign.launch_restrictions = { ...campaign.launch_restrictions, ...patch };
}

/** Close the campaign and seal its signals with a digest. */
export function finalizeCampaign(now?: Date): CoverageSignals | null {
  if (!campaign) return null;
  if (campaign.status === "completed") return campaign;
  const end = now ?? new Date();
  campaign.finalized_at = nowIso(end);
  campaign.measured_duration_seconds = Math.max(0, Math.round((end.getTime() - new Date(campaign.started_at).getTime()) / 1000));
  campaign.status = "completed";
  campaign.digest = sha256(JSON.stringify(coreOf(campaign)));
  return campaign;
}

/** Recompute the digest and compare — false means the record was edited. */
export function verifyCoverageDigest(sig: CoverageSignals | null | undefined): boolean {
  if (!sig || !sig.digest) return sig ? true : false;
  return sha256(JSON.stringify(coreOf(sig))) === sig.digest;
}

/** Reset module state (tests / a fresh engagement). */
export function resetCoverage(): void {
  campaign = null;
}

export interface FloorCheck {
  met: boolean;
  failures: string[];
}

/** Check the coverage floors on a signal record. */
export function coverageFloorCheck(sig: CoverageSignals | null | undefined): FloorCheck {
  if (!sig) return { met: false, failures: ["no coverage signals recorded"] };
  const failures: string[] = [];
  if (sig.status !== "completed") failures.push("campaign not completed");
  if (sig.measured_duration_seconds === null || sig.measured_duration_seconds < MIN_DURATION_SECONDS) {
    failures.push(`measured duration under ${MIN_DURATION_SECONDS}s`);
  }
  if (sig.agents.length < MIN_AGENTS) failures.push(`fewer than ${MIN_AGENTS} agents`);
  if (sig.assets.length < MIN_ASSETS) failures.push(`fewer than ${MIN_ASSETS} asset`);
  if (sig.commands_executed < MIN_COMMANDS) failures.push(`fewer than ${MIN_COMMANDS} commands`);
  return { met: failures.length === 0, failures };
}
