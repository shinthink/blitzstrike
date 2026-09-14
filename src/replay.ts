/** Replay verification (k-of-n) — a finding is only "verified" when the SAME
 *  check reproduces in fresh attempts with a fresh marker.
 *
 *  Each attempt is an independent `strikeVerify` (baseline + marker + negative
 *  control) using a NEW random marker, so a cached/one-off reflection cannot
 *  repeat by accident. Attempts that could not complete (blocked / unreachable)
 *  do NOT count toward k.
 *
 *    verified   >= k attempts confirmed
 *    unstable   even if every remaining attempt confirmed, k could not be reached
 *    candidate  verification could not complete (target blocked) — human review
 */
import { strikeVerify, type StrikeVerifyInput, type StrikeVerdict } from "./strike.js";

export interface ReplayInput extends Omit<StrikeVerifyInput, "marker" | "control"> {
  /** Attempts (default 3, 1..10). */
  n?: number;
  /** Required confirmed attempts (default 2, 1..n). */
  k?: number;
}

export interface ReplayAttempt {
  attempt: number;
  marker: string;
  status: StrikeVerdict["status"];
  marker_reflected: boolean;
  control_reflected: boolean;
  bypass?: string;
  reason: string;
  response_leaks?: StrikeVerdict["response_leaks"];
}

export interface ReplayResult {
  url: string;
  n: number;
  k: number;
  completed: number;
  violations: number;
  status: "verified" | "unstable" | "candidate";
  attempts: ReplayAttempt[];
  reason: string;
}

function freshMarker(i: number): string {
  return `RS${Date.now().toString(36).toUpperCase()}${i}${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
}

export async function replayVerify(input: ReplayInput): Promise<ReplayResult> {
  const n = Math.max(1, Math.min(10, Math.floor(input.n ?? 3)));
  const k = Math.max(1, Math.min(n, Math.floor(input.k ?? 2)));
  const attempts: ReplayAttempt[] = [];
  let violations = 0;
  let completed = 0;

  for (let i = 1; i <= n; i++) {
    const marker = freshMarker(i);
    let v: StrikeVerdict;
    try {
      v = await strikeVerify({ ...input, marker });
    } catch (err) {
      attempts.push({
        attempt: i,
        marker,
        status: "blocked",
        marker_reflected: false,
        control_reflected: false,
        reason: `attempt failed: ${String((err as Error)?.message ?? err)}`,
      });
      continue;
    }
    if (v.status === "blocked") {
      attempts.push({ attempt: i, marker, status: v.status, marker_reflected: false, control_reflected: false, reason: v.reason });
      continue;
    }
    completed += 1;
    if (v.status === "confirmed") violations += 1;
    attempts.push({
      attempt: i,
      marker,
      status: v.status,
      marker_reflected: v.marker_reflected,
      control_reflected: v.control_reflected,
      ...(v.bypass ? { bypass: v.bypass } : {}),
      ...(v.response_leaks ? { response_leaks: v.response_leaks } : {}),
      reason: v.reason,
    });
    if (violations >= k) break;
    if (violations + (n - i) < k) break; // k can no longer be reached
  }

  let status: ReplayResult["status"];
  let reason: string;
  if (violations >= k) {
    status = "verified";
    reason = `${violations}/${n} attempts confirmed (needed ${k}) — reproducible with a fresh marker each time`;
  } else if (violations + (n - completed) < k) {
    status = "unstable";
    reason = `${violations}/${n} attempts confirmed (needed ${k}) — the rest can no longer reach k`;
  } else {
    status = "candidate";
    reason = `verification could not complete (${completed}/${n} attempts ran, ${violations} confirmed) — human review`;
  }
  return { url: input.url, n, k, completed, violations, status, attempts, reason };
}
