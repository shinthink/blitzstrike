/** Hunting intel — precision + prioritization signals.
 *
 *  Two deterministic, data-driven tools that make the "what to hunt" and "am I
 *  even looking at the real target" decisions concrete:
 *
 *   1. resolveCheck(host) — DNS SINKHOLE detection. Some ISPs / countries
 *      redirect whole categories of domains (gambling, adult, streaming) to a
 *      blocking/sinkhole page. If undetected, a scanner audits the sinkhole
 *      (a .gov / "blocked" warning page) instead of the real site. Compares the
 *      local resolver against public DNS (8.8.8.8 / 1.1.1.1) and probes the
 *      local IP for blocking-page content — the CONTENT is the signal, because
 *      a different IP set alone is normal for CDN/anycast.
 *
 *   2. watchlist() — the most-reported bug-bounty classes (CWE frequency) and
 *      high-value CVEs, each with payout range + a "saturated" flag, joined to
 *      a Blitz Strike detector pattern for grounding. Prioritize high-frequency,
 *      high-payout, NOT-yet-saturated classes; skip the saturated/low-value ones.
 */
import { execFileSync } from "node:child_process";
import { resolve4, Resolver } from "node:dns/promises";
import { safeRegexTest } from "./safe-pattern.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { patternLookup } from "./patterns.js";
import { loadCorpusEntries } from "./nuclei-corpus.js";

// Package-root-relative resolution (NOT process.cwd() — the MCP server may be
// launched from any directory via npx / the compiled binary).
const ROOT = join(fileURLToPath(new URL(".", import.meta.url)), "..");

// ---------------------------------------------------------------------------
// resolveCheck — DNS sinkhole / blocking-page detection
// ---------------------------------------------------------------------------

const BLOCKING_KEYWORDS =
  /internet positif|kominfo|\.go\.id\b|pemblokiran|ditutup|dilarang|akses dibatasi|blocked|restricted|illegal|advertencia|coljuegos|regulat|forbidden|this (site|website) has been (blocked|banned)/i;

/** Strict hostname guard — rejects anything with shell/URL metacharacters before
 *  the value ever reaches a subprocess or DNS resolver. */
const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

export function isValidHostname(host: string): boolean {
  return host.length <= 253 && HOSTNAME_RE.test(host);
}

/** Pure content check — does the body look like an ISP/country blocking page? */
export function isBlockingContent(text: string): boolean {
  return BLOCKING_KEYWORDS.test(text);
}

export interface ResolveCheckResult {
  host: string;
  local_ips: string[];
  public_ips: string[];
  sinkhole: boolean;
  verdict: string;
  evidence: string;
}

async function localResolve(host: string): Promise<string[]> {
  try { return await resolve4(host); } catch { return []; }
}

async function publicResolve(host: string): Promise<string[]> {
  const r = new Resolver();
  r.setServers(["8.8.8.8", "1.1.1.1"]);
  try { return await r.resolve4(host); } catch { return []; }
}

/** Probe `ip` for the real host (curl --resolve) and detect blocking-page content.
 *  Uses execFileSync (no shell) — host/ip are literal argv, never shell text. */
function probeBlockingPage(host: string, ip: string, timeoutMs = 8000): { probed: boolean; sinkhole: boolean; preview: string } {
  for (const port of ["443", "80"]) {
    const scheme = port === "443" ? "https" : "http";
    try {
      const out = execFileSync(
        "curl",
        ["-sk", "-m", "6", "--resolve", `${host}:${port}:${ip}`, `${scheme}://${host}/`],
        { encoding: "utf8", timeout: timeoutMs, stdio: ["ignore", "pipe", "ignore"] },
      );
      const preview = out.replace(/\s+/g, " ").trim().slice(0, 300);
      if (!preview) continue;
      return { probed: true, sinkhole: BLOCKING_KEYWORDS.test(preview), preview };
    } catch {
      /* port refused / timeout — try the next */
    }
  }
  return { probed: false, sinkhole: false, preview: "" };
}

export async function resolveCheck(host: string): Promise<ResolveCheckResult> {
  const clean = host.replace(/^https?:\/\//, "").split("/")[0];
  if (!isValidHostname(clean)) {
    return { host: clean, local_ips: [], public_ips: [], sinkhole: false, verdict: "invalid", evidence: "not a valid hostname — rejected before DNS/subprocess" };
  }
  const local = await localResolve(clean);
  const pub = await publicResolve(clean);

  if (local.length === 0 && pub.length === 0) {
    return { host: clean, local_ips: [], public_ips: [], sinkhole: false, verdict: "unresolvable", evidence: "no A record from local or public DNS" };
  }
  if (local.length === 0) {
    return { host: clean, local_ips: [], public_ips: pub, sinkhole: false, verdict: "local-unresolvable", evidence: "local resolver returned no A record; public DNS resolves. Use the public IP to reach the real target." };
  }

  const firstLocal = local[0];
  const probe = probeBlockingPage(clean, firstLocal);

  if (probe.sinkhole) {
    return {
      host: clean, local_ips: local, public_ips: pub, sinkhole: true,
      verdict: "sinkhole",
      evidence: `local IP ${firstLocal} serves a blocking/sinkhole page ("${probe.preview.slice(0, 120)}"). Audit the PUBLIC IP (${pub[0] ?? "n/a"}) instead — e.g. curl --resolve ${clean}:443:${pub[0]} https://${clean}/`,
    };
  }
  if (!probe.probed) {
    return { host: clean, local_ips: local, public_ips: pub, sinkhole: false, verdict: "inconclusive", evidence: "local IP did not respond on 443/80 — inconclusive; for sensitive niches prefer the public IP anyway." };
  }
  const ipDiff = new Set(local).size !== new Set(pub).size || !pub.every((ip) => local.includes(ip));
  return {
    host: clean, local_ips: local, public_ips: pub, sinkhole: false,
    verdict: ipDiff ? "clean-cdn" : "clean",
    evidence: ipDiff
      ? "local and public IPs differ but the local page shows no blocking content (normal for CDN/anycast/round-robin)."
      : "local resolution matches public DNS and shows no blocking content.",
  };
}

// ---------------------------------------------------------------------------
// watchlist — known CWE/CVE frequency + payout (prioritized, joined to patterns)
// ---------------------------------------------------------------------------

interface WatchlistEntry {
  cwe: string;
  name: string;
  rank: number;
  saturated: boolean;
  pattern: string | null;
  payout_min: number | null;
  payout_max: number | null;
  typical_payout: string;
  notes: string;
  grounded: boolean;
}

interface CveEntry {
  cve: string;
  name: string;
  product: string;
  class: string;
  epss?: number;
  reports?: number;
  fingerprint?: string;
  payout_hint?: string;
  match?: string;
  fixed_in?: string | null;
  version_key?: string | null;
  severity?: string;
}

export interface WatchlistResult {
  cwe_frequency: WatchlistEntry[];
  cve_watchlist: CveEntry[];
  recommendation: string;
}

function loadWatchlist(): { cwe_frequency: any[]; cve_watchlist: CveEntry[] } {
  const raw = readFileSync(join(ROOT, "intelligence", "watchlist.json"), "utf8");
  const data = JSON.parse(raw);
  return { cwe_frequency: data.cwe_frequency ?? [], cve_watchlist: data.cve_watchlist ?? [] };
}

/** Load the CVE corpus — live from nuclei-templates when present (auto-fresh
 *  after `nuclei -update-templates`), else the bundled snapshot. */
function loadCorpus(): CveEntry[] {
  return loadCorpusEntries().map((c) => ({
    cve: c.cve,
    name: c.name,
    product: c.product,
    class: "",
    epss: c.epss,
    reports: 0,
    fingerprint: c.product,
    match: c.match,
    fixed_in: null,
    version_key: null,
    severity: c.severity,
  }));
}

function fmtPayout(min: number | null, max: number | null): string {
  if (min == null || max == null) return "n/a";
  const f = (n: number): string => (n >= 1000 ? `$${(n / 1000).toFixed(n % 1000 === 0 ? 0 : 1)}K` : `$${n}`);
  return `${f(min)}–${f(max)}`;
}

export function watchlist(): WatchlistResult {
  const { cwe_frequency, cve_watchlist } = loadWatchlist();
  const entries: WatchlistEntry[] = cwe_frequency.map((e) => {
    const pat = e.pattern ? patternLookup(e.pattern) : null;
    const payoutMin = e.payout_min ?? pat?.payout_min ?? null;
    const payoutMax = e.payout_max ?? pat?.payout_max ?? null;
    return {
      cwe: e.cwe,
      name: e.name,
      rank: e.rank,
      saturated: e.saturated,
      pattern: e.pattern ?? null,
      payout_min: payoutMin,
      payout_max: payoutMax,
      typical_payout: fmtPayout(payoutMin, payoutMax),
      notes: e.notes,
      grounded: pat != null,
    };
  }).sort((a, b) => a.rank - b.rank);

  const unsaturated = entries.filter((e) => !e.saturated);
  const topCve = cve_watchlist.filter((c) => (c.epss ?? 0) >= 0.8 || (c.reports ?? 0) >= 100).slice(0, 4).map((c) => c.cve).join(", ");
  const recommendation = `Prioritize the ${unsaturated.length} non-saturated classes (top: ${unsaturated.slice(0, 3).map((e) => e.cwe).join(", ")}) — high frequency + high payout + not yet saturated. Skip saturated/low-value classes (XSS/CSRF/open-redirect standalone) unless they chain into account takeover. FINGERPRINT FIRST: if the target stack matches a watchlist product (Next.js, Kibana, Langflow, Confluence/Jira, PAN-OS, Grafana), test that specific CVE — top EPSS/report CVEs: ${topCve}.`;

  return { cwe_frequency: entries, cve_watchlist, recommendation };
}

/** Simple semver comparison (numeric dot-separated; prerelease/build tags treated
 *  as 0). Returns true when `a` is strictly lower than `b`. */
export function semverLt(a: string, b: string): boolean {
  const pa = a.replace(/^v/, "").split(/[-+.]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[-+.]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x < y;
  }
  return false;
}

export interface DetectedVersion {
  product: string;
  version: string;
}

/** Generic words that appear in product names AND ordinary page text — they
 *  never identify a product on their own (the nuclei corpus match regexes are
 *  deliberately broad, so a raw regex hit on a marketing page is not evidence). */
const CVE_PRODUCT_STOPWORDS = new Set([
  "the", "and", "for", "of", "via", "by", "in", "on", "to", "with", "from",
  "wordpress", "wp", "joomla", "drupal", "plugin", "plugins", "theme", "themes", "component", "components", "module", "extension", "addons", "addon",
  "remote", "code", "execution", "vulnerability", "vulnerabilities", "unauthenticated", "authenticated", "arbitrary",
  "file", "files", "read", "write", "upload", "download", "injection", "bypass", "disclosure", "exposure", "information", "sensitive",
  "server", "side", "request", "forgery", "access", "control", "management", "service", "services", "update", "updated",
  "application", "software", "system", "systems", "tool", "tools", "script", "command", "sql", "xss", "csrf", "ssrf", "rce", "lfi", "xxe",
  "core", "lite", "pro", "free", "plus", "builder", "website", "page", "pages", "site", "sites", "web", "http", "https", "ssl", "tls",
  "windows", "admin", "panel", "dashboard", "api", "login", "auth", "authentication", "authorization", "privilege", "escalation",
  "cross", "scripting", "local", "directory", "traversal", "path", "open", "redirect", "denial", "stack", "buffer", "overflow",
  "deserialization", "validation", "improper", "credentials", "hardcoded", "username", "enumeration", "storage", "network", "attached",
  "limited", "inc", "ltd", "dev", "ci", "backend", "frontend", "server-side", "client",
]);

/** Distinctive tokens of a CVE product name (generic words removed). */
export function cveProductTokens(product: string): string[] {
  const toks = (product ?? "")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2 && !CVE_PRODUCT_STOPWORDS.has(t));
  return [...new Set(toks)];
}

/** True when the CVE product starts an identifier segment of the haystack (a
 *  plugin slug, a detected tech/version product, a generator string) and the
 *  CVE regex matches that same segment — so "Events Calendar" is not confirmed
 *  by the slug modern-events-calendar-lite */
export function cveProductConfirmed(product: string, haystack: string, regex?: string): boolean {
  // The product must appear inside ONE haystack segment (a URL, a header value,
  // a generator string) — all its distinctive tokens together with the regex
  // match. "Header" in headerBuilder.min.js + "http" in a URL elsewhere is not
  // "Joomla HTTP Header"; "modern-events-calendar-lite" is "Modern Events
  // Calendar" (the word "lite" is generic).
  const segs = haystack.split(/\s+/).filter(Boolean);
  const matches = (seg: string): boolean => {
    if (!regex) return true;
    try {
      return safeRegexTest(regex, seg);
    } catch {
      return false;
    }
  };
  const startsWith = (seg: string, phraseToks: string[]): boolean => {
    const st = seg.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    if (st.length < phraseToks.length) return false;
    return phraseToks.every((t, i) => st[i] === t);
  };
  const toks = cveProductTokens(product);
  if (toks.length) {
    // The product phrase must start the identifier segment: "modern events
    // calendar" matches the slug modern-events-calendar-lite, while "events
    // calendar" (a different plugin) does not.
    return segs.some((seg) => startsWith(seg, toks) && matches(seg));
  }
  const phraseToks = (product ?? "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (!phraseToks.length) return false;
  return segs.some((seg) => startsWith(seg, phraseToks) && matches(seg));
}

/** Version bound written in a CVE name ("... <5.16.5 ..." / "... <= 6.2 ..."). */
function nameVersionBound(name: string): { bound: string; inclusive: boolean } | null {
  const m = /(<=|<)\s*([0-9]+(?:\.[0-9]+)+)/.exec(name ?? "");
  return m ? { bound: m[2], inclusive: m[1] === "<=" } : null;
}

/** Detected version belonging to a CVE product (by normalized name, then by
 *  shared distinctive token — "modern-events-calendar-lite" matches "Modern
 *  Events Calendar Lite"). */
function versionForProduct(product: string, versions: DetectedVersion[]): string | null {
  const norm = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const pToks = cveProductTokens(product);
  if (pToks.length) {
    // All distinctive tokens of a detected product must belong to the CVE
    // product ("modern events calendar" ⊂ "Modern Events Calendar Lite"); a
    // looser overlap would compare a plugin CVE against the WordPress version.
    const all = versions.find((v) => {
      const vt = cveProductTokens(v.product);
      return vt.length > 0 && vt.every((t) => pToks.includes(t));
    });
    if (all) return all.version;
    const some = versions.find((v) => cveProductTokens(v.product).some((t) => pToks.includes(t)));
    return some?.version ?? null;
  }
  // Generic product ("WordPress"): match the phrase against the detected product.
  const phrase = norm(product);
  const v = versions.find((x) => {
    const vn = norm(x.product);
    return vn.length > 0 && phrase.includes(vn);
  });
  return v?.version ?? null;
}

/** Fingerprint-first: match a set of detected techs (and the raw headers/body)
 *  against the CVE watchlist + the nuclei-derived CVE corpus — returns the
 *  specific CVEs to test when the target stack matches a known product. The
 *  hand-curated watchlist (with `fixed_in`/`version_key`) OVERRIDES a corpus
 *  entry of the same CVE; a detected version >= fixed_in is excluded as
 *  patched. Results are ranked by EPSS then severity and capped at 20. */
export function watchlistCveMatches(techs: string[], headers: Record<string, string> = {}, body: string = "", versions: DetectedVersion[] = [], max = 20): CveEntry[] {
  const { cve_watchlist } = loadWatchlist();
  const corpus = loadCorpus();
  // Header NAMES are generic (link, server, via) — only their values are
  // evidence, and cookie/date wording ("17 Jan 2027") is not a product name.
  const headerText = Object.values(headers)
    .join(" ")
    .replace(/\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b/gi, " ")
    .replace(/\b\d{1,2}:\d{2}:\d{2}(?:\s+GMT)?\b/gi, " ");
  const haystack = `${techs.join(" ")} ${headerText} ${body}`.toLowerCase();

  // Merge: hand-curated entries take precedence over the corpus by CVE.
  const curated = new Map(cve_watchlist.map((c) => [c.cve, c]));
  const merged = [...corpus.filter((c) => !curated.has(c.cve)), ...cve_watchlist];

  const matched = merged.filter((c) => {
    const m = c.match;
    if (!m) return false;
    let ok = false;
    try {
      ok = safeRegexTest(m, haystack);
    } catch {
      ok = false;
    }
    if (!ok) return false;
    // The regex matched somewhere in the page — but the corpus patterns are
    // broad ("windows|update", "link|storage", "one|vmware|workspace"). Require
    // the CVE's product to be named in the haystack as well.
    if (!cveProductConfirmed(c.product ?? "", haystack, m)) return false;
    const fixedIn = c.fixed_in;
    const vkey = c.version_key;
    if (fixedIn && vkey) {
      const v = versions.find((x) => x.product.toLowerCase().includes(vkey.toLowerCase()));
      if (v?.version && !semverLt(v.version, fixedIn)) return false;
    } else {
      // No curated bound: read "<x.y.z" from the CVE name and drop it when the
      // detected product version is at or above the bound.
      const bound = nameVersionBound(c.name ?? "");
      if (bound) {
        const v = versionForProduct(c.product ?? "", versions);
        if (v && (bound.inclusive ? semverLt(bound.bound, v) : !semverLt(v, bound.bound))) return false;
      }
    }
    return true;
  });

  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  matched.sort((a, b) => {
    const ea = a.epss ?? 0;
    const eb = b.epss ?? 0;
    if (ea !== eb) return eb - ea;
    return (sevRank[a.severity ?? ""] ?? 9) - (sevRank[b.severity ?? ""] ?? 9);
  });

  return matched.slice(0, max);
}
