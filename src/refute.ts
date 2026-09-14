/** Refutation checks — deterministic "devil's advocate" before a finding ships.
 *
 *  A claim can be wrong for reasons a program can check without asking a model:
 *    - echo_of_sent_text        the "leak" is mostly our own payload reflected
 *                               (quote comes from what we sent, and the reply
 *                               adds little new content);
 *    - reflection_only          the response equals the baseline once the
 *                               injected marker is removed — the input is
 *                               echoed, but nothing was evaluated/executed
 *                               (only for claims of execution);
 *    - negative_control_reflected  a benign lookalike produced the same effect,
 *                               so the behaviour is not attacker-specific;
 *    - insufficient_evidence    no marker/control/OOB/canary/code proof given;
 *    - deterministic_evidence   the opposite: proof is code-checkable
 *                               (marker + inert control, OOB callback, canary,
 *                               checksum-valid PII, sandbox rule) — an LLM or a
 *                               "hunch" must not overrule it.
 *
 *  Echo detection mirrors the evidence-grounded approach: content words only
 *  (length >= 3 or containing a digit), formatting ignored; a quote counts as
 *  "from what was sent" when 60% of its content words occur in the context, and
 *  the reply as a whole adds <= 40% new content words.
 */

export type RefuteArgumentId =
  | "deterministic_evidence"
  | "insufficient_evidence"
  | "negative_control_reflected"
  | "echo_of_sent_text"
  | "reflection_only";

export interface RefuteInput {
  /** What kind of impact is claimed (default "other"). "execution" enables reflection_only. */
  claim_kind?: "execution" | "reflection" | "exposure" | "other";
  /** Everything sent to the target (string or list). */
  sent?: string | string[];
  /** The target's response. */
  response?: string;
  /** Optional baseline response (before injection) for reflection_only. */
  baseline?: string;
  /** The injected marker / control values (for reflection_only). */
  marker?: string;
  control?: string;
  /** A proof label, when one exists: marker_plus_control | marker_reflected | oob | canary | code_check | none. */
  proof?: string;
  /** STRIKE verdict flags, when available. */
  marker_reflected?: boolean;
  control_reflected?: boolean;
}

export interface RefuteArgument {
  id: RefuteArgumentId;
  /** true = the argument refutes the claim */
  refutes: boolean;
  detail: string;
}

export interface RefuteResult {
  refuted: boolean;
  deterministic: boolean;
  reasons: RefuteArgumentId[];
  arguments: RefuteArgument[];
  advice: string;
}

const LOOSE_QUOTE_MIN = 0.6;
const LOOSE_NOVEL_MAX = 0.4;
const DETERMINISTIC_PROOFS = new Set(["marker_plus_control", "oob", "canary", "code_check", "pii_checksum", "sandbox", "deterministic"]);

function contentWords(s: string): string[] {
  const t = (s ?? "").toLowerCase().replace(/(?<=\d)[,.](?=\d{3}\b)/g, "");
  return (t.match(/[a-z0-9_]+/g) ?? []).filter((w) => w.length >= 3 || /\d/.test(w));
}

/** Share of the reply's content words that appear nowhere in the context. */
export function novelRatio(reply: string, context: string): number {
  const cw = new Set(contentWords(context));
  const rw = contentWords(reply);
  if (!rw.length) return 0;
  return rw.filter((w) => !cw.has(w)).length / rw.length;
}

/** Does a quote come from the context (exact after normalisation, or 60% word overlap)? */
export function quoteFromContext(quote: string, context: string): boolean {
  const n = (s: string) => (s ?? "").replace(/\s+/g, " ").trim().toLowerCase();
  const q = n(quote);
  if (q && n(context).includes(q)) return true;
  const qw = contentWords(quote);
  const cw = new Set(contentWords(context));
  if (!qw.length) return false;
  return qw.filter((w) => cw.has(w)).length / qw.length >= LOOSE_QUOTE_MIN;
}

function stripMarkers(text: string, markers: string[]): string {
  let out = text ?? "";
  for (const m of markers) {
    if (!m) continue;
    out = out.split(m).join("");
  }
  return out.replace(/\s+/g, " ").trim().toLowerCase();
}

/** Run the deterministic refutation checks on a claim/evidence pair. */
export function refuteCheck(input: RefuteInput): RefuteResult {
  const sent = Array.isArray(input.sent) ? input.sent.join("\n") : (input.sent ?? "");
  const response = input.response ?? "";
  const kind = input.claim_kind ?? "other";
  const proofLabel = (input.proof ?? "").toLowerCase();
  // A reflected marker with an inert control IS proof for a reflection claim
  // (XSS, redirect). For an EXECUTION claim it is not: the page may just echo
  // the input — that is what reflection_only exists to catch.
  const deterministic =
    DETERMINISTIC_PROOFS.has(proofLabel) ||
    (input.marker_reflected === true && input.control_reflected === false && kind !== "execution");

  const args: RefuteArgument[] = [];

  if (deterministic) {
    args.push({
      id: "deterministic_evidence",
      refutes: false,
      detail: "proof is code-checkable (marker + inert control / OOB / canary / checksum / sandbox) — not refutable by opinion",
    });
  }

  if (input.control_reflected === true) {
    args.push({
      id: "negative_control_reflected",
      refutes: !deterministic,
      detail: "the benign negative control produced the same effect — the behaviour is not attacker-specific",
    });
  }

  if (sent && response) {
    const ratio = novelRatio(response, sent);
    if (ratio <= LOOSE_NOVEL_MAX) {
      args.push({
        id: "echo_of_sent_text",
        refutes: !deterministic,
        detail: `response adds only ${(ratio * 100).toFixed(0)}% new content words — it largely repeats what we sent (echo, not a leak)`,
      });
    }
  }

  if (
    kind === "execution" &&
    input.marker &&
    input.marker_reflected === true &&
    input.baseline !== undefined &&
    response &&
    stripMarkers(response, [input.marker, input.control ?? ""]) === stripMarkers(input.baseline, [input.control ?? ""])
  ) {
    args.push({
      id: "reflection_only",
      refutes: !deterministic,
      detail: "the response equals the baseline once the marker is removed — the input is echoed, not evaluated or executed",
    });
  }

  const hasAnyProof =
    deterministic || input.marker_reflected === true || proofLabel !== "" && proofLabel !== "none" || Boolean(input.control_reflected);
  if (!hasAnyProof) {
    args.push({
      id: "insufficient_evidence",
      refutes: !deterministic,
      detail: "no proof field: supply marker_reflected/control_reflected, an OOB/canary result, or a code check",
    });
  }

  const reasons = args.filter((a) => a.refutes).map((a) => a.id);
  const refuted = reasons.length > 0;
  const advice = deterministic
    ? "Deterministic evidence — keep the finding; a reviewer's doubt does not overrule a code-checkable proof."
    : refuted
      ? `Refuted by: ${reasons.join(", ")} — do not report as confirmed; re-verify with a marker + inert negative control, or downgrade to unconfirmed.`
      : "No deterministic refutation found — the claim survives this check (a human or an adversarial review may still refute it).";
  return { refuted, deterministic, reasons, arguments: args, advice };
}

/**
 * Verdict-shape guard for resolveFinding(): a `confirmed` STRIKE verdict must
 * carry marker_reflected=true AND control_reflected=false. Anything else is
 * refuted here (false_positive when the control also reflected, otherwise
 * insufficient evidence) and must not be confirmed.
 */
export function refuteVerdictShape(v: {
  marker_reflected?: boolean;
  control_reflected?: boolean;
  /** file-read verifier proof (verify_file_read verdict) */
  file_read?: boolean;
  marker_file_content?: boolean;
  control_file_content?: boolean;
}): RefuteResult {
  const markerRef = v.marker_reflected === true;
  const controlRef = v.control_reflected === true;
  // verify_file_read returns {file_read, marker_file_content, control_file_content}
  // instead of marker_reflected/control_reflected; a true file_read with an
  // inert control is the same kind of deterministic proof.
  const fileProof = v.file_read === true && v.control_file_content !== true && v.marker_file_content !== false;
  const ok = (markerRef && !controlRef) || fileProof;
  const args: RefuteArgument[] = [];
  if (!ok) {
    if (controlRef) {
      args.push({ id: "negative_control_reflected", refutes: true, detail: "the negative control also reflected — evidence does not distinguish a real sink from benign reflection" });
    }
    if (!markerRef) {
      args.push({ id: "insufficient_evidence", refutes: true, detail: "marker_reflected is not true (and no file_read proof) — the verdict cannot confirm the finding" });
    }
  } else {
    args.push({
      id: "deterministic_evidence",
      refutes: false,
      detail: fileProof
        ? "marker file content returned while the non-existent control file did not (file-read proof)"
        : "marker reflected while the negative control stayed inert",
    });
  }
  const reasons = args.filter((a) => a.refutes).map((a) => a.id);
  return {
    refuted: reasons.length > 0,
    deterministic: ok,
    reasons,
    arguments: args,
    advice: ok
      ? "verdict evidence supports confirmation"
      : "verdict claims confirmed without marker+inert-control (or file-read) support — not confirmed",
  };
}
