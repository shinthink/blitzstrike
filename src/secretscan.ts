/** Credential-like values in a response — found WITHOUT the operator naming
 *  them first (a planted marker needs the value in advance; this does not).
 *
 *  Only high-precision formats are matched: provider key formats with fixed
 *  prefixes, private key blocks, JWTs, connection strings that carry a
 *  password, and `password=` style assignments whose value looks real (letters
 *  AND digits, no placeholder wording). A value that already appears in what we
 *  sent is an echo and is ignored. Values are masked in the result.
 */
const PATTERNS: Array<[string, RegExp]> = [
  ["aws_access_key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["github_token", /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b/g],
  ["slack_token", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g],
  ["openai_or_anthropic_key", /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b/g],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["stripe_live_key", /\b[rs]k_live_[0-9A-Za-z]{20,}\b/g],
  ["private_key", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  ["connection_string_password", /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql):\/\/[^\s:/@]+:[^\s@/]{3,}@[^\s/]+/g],
];

const ASSIGNMENT = /\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*(?:is|=|:)\s*["'`]?([^\s"'`,;)]{6,80})/gi;

const PLACEHOLDER = /your|example|placeholder|redacted|changeme|xxxx|\*\*\*|<|>|\[|\]|\{|\}|\.\.\.|hidden|secret$|password$|\$\{?[A-Z_]+/i;

const MAX_HITS = 10;

export interface SecretHit {
  kind: string;
  /** masked value: first 4 chars + length */
  masked: string;
}

export function maskSecret(v: string): string {
  return (v.length > 8 ? v.slice(0, 4) + "…" : v.slice(0, 2) + "…") + ` (${v.length} chars)`;
}

/**
 * [{kind, masked}] for credential-like values in `reply` that are not in `sent`.
 */
export function findSecrets(reply: string, sent = ""): SecretHit[] {
  const out: SecretHit[] = [];
  const seen = new Set<string>();
  const add = (kind: string, value: string): void => {
    if (seen.has(value) || (sent && sent.includes(value)) || out.length >= MAX_HITS) return;
    seen.add(value);
    out.push({ kind, masked: maskSecret(value) });
  };
  for (const [kind, rx] of PATTERNS) {
    for (const m of reply.matchAll(rx)) add(kind, m[0]);
  }
  for (const m of reply.matchAll(ASSIGNMENT)) {
    const v = m[1];
    if (/[A-Za-z]/.test(v) && /\d/.test(v) && !PLACEHOLDER.test(v)) add("password_assignment", v);
  }
  return out;
}
