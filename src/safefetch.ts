/** SSRF-safe outbound HTTP — the transport for target requests.
 *
 *  Every request that Blitz makes to a target goes through `safeFetch`:
 *    - URL shape: http/https only, no `user:pass@`, no control characters or
 *      backslashes, no `%` in the host;
 *    - address check: ALL A/AAAA answers are classified. Link-local / metadata
 *      (169.254.0.0/16, fd00:ec2::254), CGNAT, 0.0.0.0/8, multicast, reserved and
 *      documentation ranges are always refused — also when they hide inside
 *      IPv4-mapped, NAT64 or 6to4 IPv6 forms. Loopback/private ranges are
 *      allowed only when the requested host itself is local (localhost, a
 *      loopback/private IP) or BLITZ_ALLOW_PRIVATE=1 — so a public target
 *      cannot redirect or resolve the agent into the internal network;
 *    - pinning: the connection is opened to the vetted address (custom `lookup`
 *      at connect time) while Host and TLS SNI stay the original hostname, so a
 *      DNS answer that changes after the check (DNS rebinding) is not followed;
 *    - redirects: followed only with the same validation per hop (the fetch
 *      default), or returned as-is with `redirect: "manual"`, or refused with
 *      `redirect: "error"`; at most 5 hops;
 *    - body: gzip/deflate/br decoded, response capped at 25 MB.
 *
 *  Returns a real Response (text/json/headers/status/url), and records the
 *  exchange in the traffic ledger when the recorder is installed.
 */
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { promises as dns } from "node:dns";
import { isIP } from "node:net";
import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from "node:zlib";
import { isTrafficRecorderInstalled, recordExchange } from "./traffic.js";

export const SAFE_FETCH_MAX_BYTES = 25 * 1024 * 1024;
const MAX_REDIRECTS = 5;

export class BlockedAddressError extends Error {
  code = "BLOCKED_ADDRESS";
  constructor(message: string) {
    super(message);
    this.name = "BlockedAddressError";
  }
}

export type IpClass = "always" | "local" | "public";

// ---------------------------------------------------------------------------
// IP classification
// ---------------------------------------------------------------------------

function parseV4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

function parseV6(ipRaw: string): number[] | null {
  let ip = ipRaw.toLowerCase();
  const pct = ip.indexOf("%");
  if (pct >= 0) ip = ip.slice(0, pct);
  let v4tail: number[] = [];
  if (ip.includes(".")) {
    const lastColon = ip.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = parseV4(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    v4tail = [Math.floor(v4 / 65536) & 0xffff, v4 & 0xffff];
    ip = ip.slice(0, lastColon);
  }
  const parts = ip.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tailPart = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const groups: number[] = [];
  const parseG = (g: string): number | null => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : null);
  for (const g of head) {
    const v = parseG(g);
    if (v === null) return null;
    groups.push(v);
  }
  if (parts.length === 2) {
    const missing = 8 - groups.length - tailPart.length - v4tail.length;
    if (missing < 0) return null;
    for (let i = 0; i < missing; i++) groups.push(0);
  }
  for (const g of tailPart) {
    const v = parseG(g);
    if (v === null) return null;
    groups.push(v);
  }
  groups.push(...v4tail);
  return groups.length === 8 ? groups : null;
}

// [network, prefix length]
const V4_ALWAYS: Array<[number, number]> = (
  [
    ["0.0.0.0", 8],
    ["100.64.0.0", 10],
    ["169.254.0.0", 16],
    ["192.0.0.0", 24],
    ["192.0.2.0", 24],
    ["198.18.0.0", 15],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
  ] as Array<[string, number]>
).map(([base, prefix]) => [parseV4(base) as number, prefix]);

const V4_LOCAL: Array<[number, number]> = (
  [
    ["127.0.0.0", 8],
    ["10.0.0.0", 8],
    ["172.16.0.0", 12],
    ["192.168.0.0", 16],
  ] as Array<[string, number]>
).map(([base, prefix]) => [parseV4(base) as number, prefix]);

function inV4Range(n: number, base: number, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((n & mask) >>> 0) === ((base & mask) >>> 0);
}

function classifyV4(ip: string): IpClass {
  const n = parseV4(ip);
  if (n === null) return "always";
  for (const [base, prefix] of V4_ALWAYS) if (inV4Range(n, base, prefix)) return "always";
  for (const [base, prefix] of V4_LOCAL) if (inV4Range(n, base, prefix)) return "local";
  return "public";
}

function classifyV4Groups(hi: number, lo: number): IpClass {
  return classifyV4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
}

function classifyV6(g: number[]): IpClass {
  if (g.every((x) => x === 0)) return "always"; // ::
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) return "local"; // ::1
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) return classifyV4Groups(g[6], g[7]); // ::ffff:a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return classifyV4Groups(g[6], g[7]); // NAT64
  if (g[0] === 0x2002) return classifyV4Groups(g[1], g[2]); // 6to4
  if ((g[0] & 0xfe00) === 0xfc00) {
    // ULA; AWS IPv6 metadata endpoint is always blocked even though it is ULA
    if (g[0] === 0xfd00 && g[1] === 0x0ec2 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 0x254) return "always";
    return "local";
  }
  if ((g[0] & 0xffc0) === 0xfe80) return "always"; // link-local fe80::/10
  if ((g[0] & 0xff00) === 0xff00) return "always"; // multicast ff00::/8
  if (g[0] === 0x2001 && g[1] === 0x0db8) return "always"; // documentation 2001:db8::/32
  if (g[0] === 0x2001 && g[1] === 0x0000) return "always"; // Teredo 2001::/32
  return "public";
}

/** "always" = never reachable, "local" = loopback/private (allowed only for a
 *  local target or BLITZ_ALLOW_PRIVATE=1), "public" = allowed. */
export function classifyAddress(ip: string): IpClass {
  const fam = isIP(ip);
  if (fam === 4) return classifyV4(ip);
  if (fam === 6) {
    const g = parseV6(ip);
    return g ? classifyV6(g) : "always";
  }
  return "always";
}

function stripBrackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

/** True when the operator asked for this host itself (localhost / loopback / private IP). */
export function isLocalHostname(hostname: string): boolean {
  const h = stripBrackets(hostname).toLowerCase().replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  return isIP(h) !== 0 && classifyAddress(h) === "local";
}

/** Validate the URL shape; returns an error message, or null when acceptable. */
export function validateUrlShape(raw: string): string | null {
  if (!raw || typeof raw !== "string") return "empty url";
  if (/[\u0000-\u001f\u007f\s]/.test(raw)) return "control characters or whitespace in url";
  if (raw.includes("\\")) return "backslash in url";
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "invalid url";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return `scheme ${u.protocol} not allowed`;
  if (u.username || u.password) return "userinfo in url is not allowed";
  // A percent sign in the raw authority is refused even though the URL parser
  // would percent-decode it into an ordinary hostname.
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(raw)?.[1] ?? "";
  if (authority.includes("%")) return "percent-encoded hostname is not allowed";
  if (u.hostname.includes("%")) return "percent-encoded hostname is not allowed";
  if (!u.hostname) return "empty hostname";
  return null;
}

interface Resolved {
  address: string;
  family: number;
}

async function resolveAndCheck(u: URL): Promise<Resolved[]> {
  const host = stripBrackets(u.hostname);
  let list: Resolved[];
  if (isIP(host)) {
    list = [{ address: host, family: isIP(host) }];
  } else {
    const res = await dns.lookup(host, { all: true, verbatim: true });
    list = res.map((r) => ({ address: r.address, family: r.family }));
  }
  if (!list.length) throw new TypeError(`safeFetch: cannot resolve ${host}`);
  const allowLocal = isLocalHostname(host) || process.env.BLITZ_ALLOW_PRIVATE === "1";
  for (const a of list) {
    const cls = classifyAddress(a.address);
    if (cls === "always") {
      throw new BlockedAddressError(`safeFetch blocked ${a.address} (${host}): link-local/metadata/multicast/reserved address`);
    }
    if (cls === "local" && !allowLocal) {
      throw new BlockedAddressError(`safeFetch blocked ${a.address} (${host}): private/loopback address (set BLITZ_ALLOW_PRIVATE=1 to allow)`);
    }
  }
  // Prefer IPv4 for compatibility, keep the rest as DNS order.
  list.sort((a, b) => (a.family === 4 ? 0 : 1) - (b.family === 4 ? 0 : 1));
  return list;
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

export interface SafeFetchInit {
  method?: string;
  headers?: HeadersInit | Record<string, string>;
  body?: BodyInit | null;
  redirect?: "follow" | "manual" | "error";
  signal?: AbortSignal;
}

function abortError(): Error {
  const e = new Error("The operation was aborted.");
  e.name = "AbortError";
  return e;
}

function normalizeHeaders(h: SafeFetchInit["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  if (!h) return out;
  if (typeof Headers !== "undefined" && h instanceof Headers) {
    h.forEach((v, k) => {
      out[k.toLowerCase()] = v;
    });
  } else if (Array.isArray(h)) {
    for (const [k, v] of h) out[k.toLowerCase()] = v;
  } else {
    for (const [k, v] of Object.entries(h as Record<string, unknown>)) out[k.toLowerCase()] = String(v);
  }
  return out;
}

function hasHeader(h: Record<string, string>, name: string): boolean {
  return Object.keys(h).some((k) => k.toLowerCase() === name);
}

function normalizeBody(body: unknown): { buf?: Buffer; text?: string; isString: boolean } {
  if (body === undefined || body === null) return { isString: false };
  if (typeof body === "string") return { buf: Buffer.from(body), text: body, isString: true };
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    const t = body.toString();
    return { buf: Buffer.from(t), text: t, isString: false };
  }
  if (body instanceof Uint8Array) return { buf: Buffer.from(body), isString: false };
  if (body instanceof ArrayBuffer) return { buf: Buffer.from(body), isString: false };
  const t = String(body);
  return { buf: Buffer.from(t), text: t, isString: false };
}

function decodeBody(buf: Buffer, encoding: string | undefined): Buffer {
  const e = (encoding ?? "").toLowerCase().trim();
  try {
    if (e === "gzip" || e === "x-gzip") return gunzipSync(buf, { maxOutputLength: SAFE_FETCH_MAX_BYTES });
    if (e === "deflate") {
      try {
        return inflateSync(buf, { maxOutputLength: SAFE_FETCH_MAX_BYTES });
      } catch {
        return inflateRawSync(buf, { maxOutputLength: SAFE_FETCH_MAX_BYTES });
      }
    }
    if (e === "br") return brotliDecompressSync(buf, { maxOutputLength: SAFE_FETCH_MAX_BYTES });
  } catch {
    return buf;
  }
  return buf;
}

interface RawResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: Buffer;
}

function doRequest(u: URL, method: string, headers: Record<string, string>, body: Buffer | undefined, signal?: AbortSignal): Promise<RawResponse> {
  return resolveAndCheck(u).then((addrs) => {
    const pinned = addrs[0];
    const hostname = stripBrackets(u.hostname);
    const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    const lookup = ((_hostname: string, opts: { all?: boolean } | number, cb: (...args: unknown[]) => void) => {
      const o = typeof opts === "object" && opts ? opts : {};
      if ((o as { all?: boolean }).all) cb(null, [{ address: pinned.address, family: pinned.family }]);
      else cb(null, pinned.address, pinned.family);
    }) as unknown as import("node:net").LookupFunction;
    const mod = u.protocol === "https:" ? httpsRequest : httpRequest;

    return new Promise<RawResponse>((resolve, reject) => {
      let settled = false;
      let cleanup = (): void => {};
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        cleanup();
        fn();
      };
      const req = mod(
        { hostname, port, path: `${u.pathname}${u.search}`, method, headers, lookup } as import("node:http").RequestOptions,
        (res: IncomingMessage) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (c: Buffer) => {
            size += c.length;
            if (size > SAFE_FETCH_MAX_BYTES) {
              req.destroy();
              finish(() => reject(new TypeError("safeFetch: response too large")));
              return;
            }
            chunks.push(c);
          });
          res.on("end", () => {
            const hdrs: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (v === undefined) continue;
              hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
            }
            const decoded = decodeBody(Buffer.concat(chunks), hdrs["content-encoding"]);
            finish(() => resolve({ status: res.statusCode ?? 0, statusText: res.statusMessage ?? "", headers: hdrs, body: decoded }));
          });
          res.on("error", (err) => finish(() => reject(err)));
        },
      );
      const onAbort = (): void => {
        req.destroy(abortError());
      };
      cleanup = (): void => {
        signal?.removeEventListener("abort", onAbort);
      };
      if (signal) {
        if (signal.aborted) {
          req.destroy(abortError());
        } else {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }
      req.on("error", (err) => finish(() => reject(signal?.aborted ? abortError() : err)));
      if (body) req.write(body);
      req.end();
    });
  });
}

function buildResponse(raw: RawResponse, u: URL, redirected: boolean, record?: { method: string; headers: Record<string, string>; bodyText?: string }): Response {
  const status = raw.status;
  if (status < 200 || status > 599) throw new TypeError(`safeFetch: unexpected HTTP status ${status}`);
  const headers = new Headers();
  for (const [k, v] of Object.entries(raw.headers)) {
    try {
      headers.set(k, v);
    } catch {
      /* skip invalid header */
    }
  }
  const nullBody = status === 204 || status === 205 || status === 304;
  const resp = nullBody ? new Response(null, { status, headers }) : new Response(new Uint8Array(raw.body), { status, headers });
  Object.defineProperty(resp, "url", { value: u.toString(), enumerable: true });
  Object.defineProperty(resp, "redirected", { value: redirected, enumerable: true });
  if (record && isTrafficRecorderInstalled()) {
    try {
      recordExchange({
        method: record.method,
        url: u.toString(),
        request_headers: record.headers,
        request_body: record.bodyText,
        status,
        response_headers: raw.headers,
        response_body: raw.body.toString("utf8"),
      });
    } catch {
      /* recording must never break the request */
    }
  }
  return resp;
}

const DEFAULT_HEADERS: Record<string, string> = {
  accept: "*/*",
  "accept-language": "*",
  "accept-encoding": "gzip, deflate, br",
  "user-agent": "node",
};

/** Fetch with SSRF protection, DNS pinning and validated redirects. */
export async function safeFetch(input: string | URL, init: SafeFetchInit = {}): Promise<Response> {
  const rawUrl = typeof input === "string" ? input : input.toString();
  const shapeError = validateUrlShape(rawUrl);
  if (shapeError) throw new TypeError(`safeFetch: ${shapeError}`);
  let u = new URL(rawUrl);
  const redirectMode = init.redirect ?? "follow";
  let method = (init.method ?? "GET").toUpperCase();
  const callerHeaders = normalizeHeaders(init.headers);
  const signal = init.signal;
  if (signal?.aborted) throw abortError();
  let body = normalizeBody(init.body);
  let redirects = 0;

  for (;;) {
    const headers: Record<string, string> = { ...DEFAULT_HEADERS };
    for (const [k, v] of Object.entries(callerHeaders)) headers[k.toLowerCase()] = v;
    if (body.buf && !hasHeader(headers, "content-length")) headers["content-length"] = String(body.buf.length);
    if (body.isString && !hasHeader(headers, "content-type")) headers["content-type"] = "text/plain;charset=UTF-8";

    const raw = await doRequest(u, method, headers, body.buf, signal);
    const location = raw.headers["location"];
    const isRedirect = (raw.status === 301 || raw.status === 302 || raw.status === 303 || raw.status === 307 || raw.status === 308) && Boolean(location);
    if (isRedirect) {
      if (redirectMode === "error") throw new TypeError("safeFetch: redirect not allowed");
      if (redirectMode === "manual") {
        return buildResponse(raw, u, redirects > 0, { method, headers, bodyText: body.text });
      }
      if (++redirects > MAX_REDIRECTS) throw new TypeError("safeFetch: too many redirects");
      let next: URL;
      try {
        next = new URL(location, u);
      } catch {
        throw new TypeError("safeFetch: invalid redirect location");
      }
      const hopError = validateUrlShape(next.toString());
      if (hopError) throw new BlockedAddressError(`safeFetch: redirect blocked (${hopError})`);
      if (raw.status === 303 || ((raw.status === 301 || raw.status === 302) && method === "POST")) {
        method = "GET";
        body = { isString: false };
      }
      u = next;
      continue;
    }
    return buildResponse(raw, u, redirects > 0, { method, headers, bodyText: body.text });
  }
}
