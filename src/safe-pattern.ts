/** Safe regex — bounded validation for agent/data-supplied patterns.
 *
 *  A pattern that a model (or a scraped page) supplies is compiled by the JS
 *  regex engine, which backtracks. A pattern such as `(a+)+$` against a
 *  target-controlled body is a CPU bomb (ReDoS). We cannot cheaply replace the
 *  engine with a linear NFA here, so we refuse the constructs that make
 *  backtracking explosive and put hard limits on pattern length, nesting,
 *  quantifier count and scanned input:
 *    - lookaround assertions       -> rejected
 *    - backreferences (\\1, \\k<x>) -> rejected
 *    - a quantified group whose body already has an unbounded quantifier
 *      (e.g. `(a+)+`, `(\\w*)*`, `(a{2,}){2,}`) -> rejected
 *    - more than MAX_UNBOUNDED_QUANTIFIERS unbounded quantifiers -> rejected
 *    - pattern longer than MAX_PATTERN_LENGTH -> rejected
 *    - input scanned is capped at MAX_PATTERN_INPUT_CHARS
 */

export const MAX_PATTERN_LENGTH = 512;
export const MAX_PATTERN_INPUT_CHARS = 262_144;
export const MAX_UNBOUNDED_QUANTIFIERS = 6;
export const MAX_GROUP_DEPTH = 16;

export interface PatternCheck {
  ok: boolean;
  reason?: string;
}

export class UnsafePatternError extends Error {
  code = "UNSAFE_PATTERN";
  constructor(reason: string) {
    super(`UNSAFE_PATTERN: ${reason}`);
    this.name = "UnsafePatternError";
  }
}

function isDigit19(ch: string | undefined): boolean {
  return ch !== undefined && ch >= "1" && ch <= "9";
}

interface QuantifierInfo {
  unbounded: boolean;
  next: number;
}

/** Parse a quantifier token starting at i (returns null when none). */
function readQuantifier(pattern: string, i: number): QuantifierInfo | null {
  const ch = pattern[i];
  if (ch === "*" || ch === "+") return { unbounded: true, next: i + 1 };
  if (ch === "?") return { unbounded: false, next: i + 1 };
  if (ch === "{") {
    const m = /^\{(\d*)(?:,(\d*))?\}/.exec(pattern.slice(i));
    if (!m) return null;
    const upper = m[2];
    const unbounded = upper !== undefined && upper === "";
    return { unbounded, next: i + m[0].length };
  }
  return null;
}

function skipClass(pattern: string, i: number): number {
  // i points at '[' — return index just after the closing ']'
  let j = i + 1;
  if (pattern[j] === "^") j += 1;
  if (pattern[j] === "]") j += 1;
  while (j < pattern.length) {
    if (pattern[j] === "\\") { j += 2; continue; }
    if (pattern[j] === "]") return j + 1;
    j += 1;
  }
  return j;
}

interface GroupFrame {
  unbounded: boolean;
  alternation: boolean;
}

/** Validate a regex pattern against the bounded, backtracking-hostile constructs. */
export function validateSafePattern(pattern: string): PatternCheck {
  if (typeof pattern !== "string" || pattern.length === 0) return { ok: false, reason: "pattern must be a non-empty string" };
  if (pattern.length > MAX_PATTERN_LENGTH) return { ok: false, reason: `pattern exceeds ${MAX_PATTERN_LENGTH} characters` };
  if (/[\u0000-\u0008\u000e-\u001f]/.test(pattern)) return { ok: false, reason: "pattern contains control characters" };

  if (/\(\?[=!]/.test(pattern) || /\(\?<[=!]/.test(pattern)) {
    return { ok: false, reason: "lookaround assertions are not allowed" };
  }

  // Backreference scan with char-class awareness.
  let inClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      const nxt = pattern[i + 1];
      if (!inClass && isDigit19(nxt)) return { ok: false, reason: "backreferences are not allowed" };
      if (!inClass && nxt === "k") return { ok: false, reason: "named backreferences are not allowed" };
      i += 1;
      continue;
    }
    if (ch === "[") inClass = true;
    else if (ch === "]") inClass = false;
  }

  // Nested-quantifier / unbounded-quantifier budget walk.
  interface LastAtom { isGroup: boolean; insideUnbounded: boolean; alternation: boolean }
  let last: LastAtom | null = null;
  const stack: GroupFrame[] = [];
  let unboundedQuantifiers = 0;
  let depth = 0;

  const applyQuantifier = (q: QuantifierInfo): PatternCheck => {
    if (last?.isGroup) {
      if (q.unbounded && last.insideUnbounded) {
        return { ok: false, reason: "nested unbounded quantifier over a quantified group (e.g. (a+)+) is not allowed" };
      }
    }
    if (q.unbounded) {
      unboundedQuantifiers += 1;
      if (unboundedQuantifiers > MAX_UNBOUNDED_QUANTIFIERS) {
        return { ok: false, reason: `more than ${MAX_UNBOUNDED_QUANTIFIERS} unbounded quantifiers` };
      }
      if (stack.length) stack[stack.length - 1].unbounded = true;
    }
    last = { isGroup: false, insideUnbounded: false, alternation: false };
    return { ok: true };
  };

  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 2;
      last = { isGroup: false, insideUnbounded: false, alternation: false };
      continue;
    }
    if (ch === "[") {
      i = skipClass(pattern, i);
      last = { isGroup: false, insideUnbounded: false, alternation: false };
      continue;
    }
    if (ch === "(") {
      depth += 1;
      if (depth > MAX_GROUP_DEPTH) return { ok: false, reason: `group nesting deeper than ${MAX_GROUP_DEPTH}` };
      stack.push({ unbounded: false, alternation: false });
      last = null;
      // Skip "(?:", "(?<name>", "(?i:" style prefixes (lookarounds already rejected).
      if (pattern[i + 1] === "?") {
        i += 2;
        if (pattern[i] === ":") i += 1;
        else if (pattern[i] === "<") {
          const close = pattern.indexOf(">", i);
          i = close >= 0 ? close + 1 : i + 1;
        } else if (pattern[i] === "i" || pattern[i] === "m" || pattern[i] === "s" || pattern[i] === "u" || pattern[i] === "-") {
          // inline flag group: skip to ':'
          while (i < pattern.length && pattern[i] !== ":") i += 1;
          if (pattern[i] === ":") i += 1;
        }
      } else {
        i += 1;
      }
      continue;
    }
    if (ch === ")") {
      depth = Math.max(0, depth - 1);
      const frame = stack.pop() ?? { unbounded: false, alternation: false };
      last = { isGroup: true, insideUnbounded: frame.unbounded, alternation: frame.alternation };
      i += 1;
      continue;
    }
    if (ch === "|") {
      if (stack.length) stack[stack.length - 1].alternation = true;
      last = null;
      i += 1;
      continue;
    }
    const q = readQuantifier(pattern, i);
    if (q) {
      if (q.unbounded && last?.isGroup && last.alternation) {
        // A quantified alternation is the second classic exponential shape:
        // (a|aa)+ — reject it; plain (foo|bar)+ without inner quantifiers is
        // also rejected to keep one deterministic rule.
        return { ok: false, reason: "quantified alternation group is not allowed" };
      }
      const applied = applyQuantifier(q);
      if (!applied.ok) return applied;
      i = q.next;
      // A lazy modifier after a quantifier is just syntax — consume it.
      if (pattern[i] === "?") i += 1;
      continue;
    }
    // ordinary atom
    last = { isGroup: false, insideUnbounded: false, alternation: false };
    i += 1;
  }

  return { ok: true };
}

/** Compile a pattern after validation. Throws UnsafePatternError when unsafe. */
export function compileSafePattern(pattern: string, flags = ""): RegExp {
  if (!/^[imsuy]*$/.test(flags)) throw new UnsafePatternError(`unsupported flags '${flags}'`);
  if (new Set(flags).size !== flags.length) throw new UnsafePatternError("duplicate flags");
  const check = validateSafePattern(pattern);
  if (!check.ok) throw new UnsafePatternError(check.reason ?? "rejected");
  try {
    return new RegExp(pattern, flags);
  } catch (err) {
    throw new UnsafePatternError(`invalid pattern: ${String((err as Error).message ?? err)}`);
  }
}

/** Test a pattern against input, validating the pattern and capping the input. */
export function safeRegexTest(pattern: string, input: string, flags = ""): boolean {
  const re = compileSafePattern(pattern, flags);
  const text = input.length > MAX_PATTERN_INPUT_CHARS ? input.slice(0, MAX_PATTERN_INPUT_CHARS) : input;
  return re.test(text);
}
