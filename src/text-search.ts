/** Small text search — BM25 + trigram similarity + synonyms.
 *
 *  Used by `tool_search` (205 tools) and reusable for any in-memory corpus
 *  (intel lookups that used to be plain `includes`). Deterministic, no deps.
 */

export interface SearchDoc {
  id: string;
  text: string;
}

export interface ScoredDoc {
  id: string;
  score: number;
}

/** Query-term expansion — the vocabulary people actually type. */
export const SEARCH_SYNONYMS: Readonly<Record<string, string[]>> = {
  sqli: ["sql", "injection"],
  xss: ["cross-site", "script"],
  rce: ["command", "execution", "code"],
  idor: ["access", "control", "bola"],
  ssrf: ["server-side", "request", "forgery"],
  lfi: ["file", "inclusion", "traversal"],
  jwt: ["token", "auth"],
  oauth: ["token", "auth"],
  report: ["generate", "findings", "report"],
  score: ["exposure", "rating", "grade"],
  verify: ["verification", "strike", "confirm"],
  hash: ["crack", "password"],
  recon: ["reconnaissance", "surface", "discover"],
  wordpress: ["wp", "plugin", "theme"],
  taint: ["dataflow", "flow", "source", "sink"],
  secret: ["credential", "key", "leak"],
  webshell: ["shell", "upload"],
  cve: ["vulnerability", "nuclei"],
  mitre: ["attack", "technique"],
  chain: ["escalation", "attack", "path"],
  header: ["http", "response"],
  cors: ["origin", "cross-origin"],
  csrf: ["token", "request"],
  upload: ["file", "upload"],
  manager: ["summary", "catalog", "list"],
  tool: ["tools", "catalog"],
};

const TOKEN_RE = /[a-z0-9]+/g;

export function tokenize(text: string): string[] {
  return (text.toLowerCase().match(TOKEN_RE) ?? []).filter((t) => t.length > 0);
}

export function trigrams(text: string): Set<string> {
  const s = `  ${text.toLowerCase()}  `;
  const out = new Set<string>();
  for (let i = 0; i < s.length - 2; i++) out.add(s.slice(i, i + 3));
  return out;
}

export function diceSimilarity(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter += 1;
  return (2 * inter) / (a.size + b.size);
}

/**
 * BM25 (k1=1.2, b=0.75) over `docs[].text` plus a name-token boost, synonym
 * expansion for the query, and a trigram tiebreaker against the doc id.
 */
export function searchDocs(
  docs: SearchDoc[],
  query: string,
  limit = 10,
  synonyms: Readonly<Record<string, string[]>> = SEARCH_SYNONYMS,
): ScoredDoc[] {
  const q = (query ?? "").trim().toLowerCase();
  if (!q) return [];
  const qTokens = tokenize(q);
  if (!qTokens.length) return [];
  const expanded = new Map<string, number>();
  for (const t of qTokens) {
    expanded.set(t, 1);
    for (const syn of synonyms[t] ?? []) {
      if (!expanded.has(syn)) expanded.set(syn, 0.6);
    }
  }

  const prepared = docs.map((d) => {
    const tokens = tokenize(d.text);
    const tf = new Map<string, number>();
    for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
    const nameTokens = new Set(tokenize(d.id));
    return { d, tokens, tf, nameTokens, tri: trigrams(d.id), len: tokens.length };
  });
  const N = prepared.length || 1;
  const avgdl = prepared.reduce((a, p) => a + p.len, 0) / N || 1;
  const df = new Map<string, number>();
  for (const term of expanded.keys()) {
    df.set(term, prepared.filter((p) => p.tf.has(term)).length);
  }
  const qTri = trigrams(q);
  const scored: ScoredDoc[] = [];
  for (const p of prepared) {
    let score = 0;
    for (const [term, weight] of expanded) {
      const f = p.tf.get(term) ?? 0;
      if (!f) continue;
      const idf = Math.log(1 + (N - (df.get(term) ?? 0) + 0.5) / ((df.get(term) ?? 0) + 0.5));
      const dl = Math.max(1, p.len);
      const bm = idf * ((f * 2.2) / (f + 1.2 * (1 - 0.75 + 0.75 * (dl / avgdl))));
      score += weight * bm * (p.nameTokens.has(term) ? 2.4 : 1);
    }
    if (q.length >= 3 && p.d.id.toLowerCase().includes(q)) score += 6;
    const tri = diceSimilarity(qTri, p.tri);
    score += tri * 1.8;
    if (score > 0.05) scored.push({ id: p.d.id, score: Math.round(score * 1000) / 1000 });
  }
  scored.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  return scored.slice(0, Math.max(0, limit));
}
