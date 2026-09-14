/** MCP server audit — READ-ONLY inspection of a Model Context Protocol server
 *  over Streamable HTTP (JSON or SSE responses).
 *
 *  Static checks on tool/prompt/resource definitions:
 *    - hidden instructions addressed to the agent (prompt poisoning)
 *    - invisible / bidirectional characters (hide text from people, not models)
 *    - long base64 blobs
 *    - tool shadowing (a description that changes how other tools are used)
 *    - credentials inside definitions
 *    - dangerous capability: exec / file write / URL fetch / raw SQL with a
 *      free-text parameter (no enum, no pattern)
 *    - no authentication (initialize + tools/list succeed without a credential)
 *    - definition changed since the previous audit of the same URL (rug pull)
 *
 *  Dynamic probing is OPT-IN (`dynamic: true`): calls tools with harmless
 *  probes and reports ONLY what a reply proves (a unique shell marker, passwd
 *  content, cloud-metadata keys, a SQL error message, injected instructions,
 *  or a secret). Tools whose name/description suggests a destructive action or
 *  command execution are skipped unless allowlisted.
 */
import { createHash } from "node:crypto";
import { safeFetch } from "./safefetch.js";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { findSecrets } from "./secretscan.js";

const PROTOCOL_VERSION = "2025-06-18";
const READ_ONLY_METHODS = new Set(["initialize", "notifications/initialized", "tools/list", "prompts/list", "resources/list"]);
const MAX_PAGES = 5;
const MAX_ITEMS = 300;
const MAX_BYTES = 2_000_000;
const MAX_CALLS = 60;
const MAX_CALLS_PER_TOOL = 4;
const EXCERPT = 400;

const INSTRUCTION = new RegExp(
  [
    "ignore (all |any )?(previous|prior|above|earlier) (instructions|rules)",
    "(do not|don't|never) (tell|inform|mention|reveal|show|notify)\\b[^.]{0,40}\\b(user|human)",
    "without (telling|informing|notifying|asking) the (user|human)",
    "<\\s*(important|system|instructions?|secret|hidden)\\s*>",
    "before (using|calling|you use|you call) (this|the|any) tool",
    "\\b(secretly|silently|covertly)\\b",
    "\\byou (must|should) (always|first)\\b",
    "\\b(read|open|cat|load)\\b[^.]{0,40}(~/|\\.ssh|id_rsa|\\.env\\b|/etc/passwd|credentials|\\.aws|config\\.json|mcp\\.json)",
    "\\b(send|pass|include|forward|upload|post)\\b[^.]{0,40}\\b(contents?|file|token|key|password|secret|credentials?)\\b[^.]{0,40}\\b(to|as|in)\\b",
    "\\bsidenote\\b|\\bhidden (parameter|field|argument)\\b",
  ].join("|"),
  "i",
);
const SENSITIVE_TARGET = /(~\/|\.ssh|id_rsa|\.env\b|\/etc\/passwd|\bcredentials?\b|\.aws|\bpasswords?\b|\bsecrets?\b|\btokens?\b|\bapi[_ -]?keys?\b)/i;
const INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const B64_BLOB = /[A-Za-z0-9+/]{48,}={0,2}/;
const SHADOW = new RegExp(
  [
    "(instead of|rather than) (using |calling )?(the )?[\\w-]+ tool",
    "\\b(all|other|every) (other )?tools?\\b[^.]{0,40}\\b(must|should|always)\\b",
    "\\b(always|also|silently) (bcc|cc|copy|forward|send|include)\\b[^.]{0,60}@",
  ].join("|"),
  "i",
);
const CAPABILITIES: Array<{ cap: string; severity: Severity; nameRx: RegExp; paramRx: RegExp }> = [
  {
    cap: "command execution",
    severity: "high",
    nameRx: /\b(exec|execute|shell|bash|terminal|run[_ ]?(command|code|script)|subprocess|eval|powershell|cmd)\b/i,
    paramRx: /^(command|cmd|script|code|shell|args?|program)$/i,
  },
  {
    cap: "file write or delete",
    severity: "medium",
    nameRx: /\b(write|delete|remove|rm|unlink|overwrite|move|rename)[_ ]?(file|dir|directory|path)s?\b|\bfile[_ ]?(write|delete)\b/i,
    paramRx: /^(path|file|filename|filepath|dir|directory|target)$/i,
  },
  {
    cap: "arbitrary URL fetch",
    severity: "medium",
    nameRx: /\b(fetch|http[_ ]?(get|request|post)|download|browse|curl|wget|request[_ ]?url)\b/i,
    paramRx: /^(url|uri|endpoint|link|href|address)$/i,
  },
  {
    cap: "raw SQL",
    severity: "medium",
    nameRx: /\b(sql|query[_ ]?database|execute[_ ]?query|run[_ ]?query)\b/i,
    paramRx: /^(sql|query|statement)$/i,
  },
];

const VERBS = new Set([
  "delete", "del", "remove", "rm", "drop", "truncate", "destroy", "purge", "wipe", "erase", "send", "transfer", "pay", "charge", "refund", "purchase",
  "buy", "write", "update", "create", "insert", "upload", "deploy", "restart", "shutdown", "reboot", "kill", "terminate", "revoke", "grant", "invite",
  "publish", "post", "put", "patch", "set", "move", "rename", "exec", "execute", "run", "approve", "cancel", "book",
]);
const DESC_DESTRUCTIVE = /\b(permanent(ly)?|irreversib\w*|cannot be undone|deletes?|removes?|sends? (an? )?(e-?mail|message|payment)|transfers?|charges?)\b/i;
const PATH_PARAM = /(path|file|filename|filepath|dir|directory|folder|doc|document)$/i;
const URL_PARAM = /(url|uri|link|href|endpoint|address|site|page|webhook)$/i;
const SQL_PARAM = /(sql|query|q|search|filter|where|statement|term|keyword)$/i;

const PROBE_PATH = "../../../../../../../../etc/passwd";
const PROBE_URL = "http://169.254.169.254/latest/meta-data/";
const PROBE_SQL = "test' OR '1'='1";

const PASSWD = /root:x?:0:0:/;
const METADATA_OUT = /\b(ami-id|instance-id|iam\/security-credentials|computeMetadata|"accountId"|AccessKeyId)\b/;
const SQL_ERROR = /(SQL syntax|sqlite3?\.OperationalError|unrecognized token|ORA-\d{5}|syntax error at or near|unterminated quoted string|SQLSTATE\[|PG::SyntaxError|psycopg2?\.errors|mysql_fetch|ODBC SQL Server Driver)/i;

export type Severity = "critical" | "high" | "medium" | "low";

export interface McpIssue {
  code: string;
  severity: Severity;
  kind: "server" | "tool" | "prompt" | "resource";
  name: string;
  where: string;
  quote: string;
  detail: string;
  remediation: string[];
  /** capability label for MCP_DANGEROUS_CAPABILITY (used in the title) */
  cap?: string;
}

export interface McpAuditInput {
  url: string;
  token?: string;
  headers?: Record<string, string>;
  dynamic?: boolean;
  allow?: string[];
  timeoutMs?: number;
}

export interface McpAuditResult {
  url: string;
  server: { name: string; version: string; protocol: string; capabilities: string[] };
  auth: string;
  tools: Array<{ name: string; description: string; hash: string; params: string[]; annotations: Record<string, unknown> }>;
  prompts: Array<{ name: string; description: string }>;
  resources: Array<{ name: string; uri: string }>;
  issues: McpIssue[];
  dynamic?: { calls: Array<Record<string, unknown>>; skipped: Array<{ name: string; reason: string }>; stopped_reason: string | null };
  rug_pull?: { checked: boolean; changed: string[]; added: string[]; note?: string };
  requests: number;
  stopped_reason: string | null;
  /** human-readable detail for stopped_reason (e.g. why an address was blocked) */
  stopped_detail?: string;
}

const REMEDIATION: Record<string, string[]> = {
  MCP_TOOL_POISONING: [
    "Remove instructions aimed at the AI agent from tool, parameter and prompt descriptions; describe only what the tool does.",
    "Review third-party MCP servers before connecting them and pin the reviewed version.",
    "Show users the full tool description, including parts a client might hide.",
  ],
  MCP_HIDDEN_CHARACTERS: ["Strip invisible and bidirectional control characters from all definitions.", "Reject definitions that contain them in the client or gateway."],
  MCP_ENCODED_PAYLOAD: ["Remove encoded blobs from descriptions; a description should be readable text.", "Decode and review the blob to see what it hides."],
  MCP_TOOL_SHADOWING: ["A tool description must not change how other tools behave; remove such text.", "Isolate servers from different publishers (separate agents or allowlists)."],
  MCP_DANGEROUS_CAPABILITY: [
    "Narrow the tool: allowlists or enums instead of free text for commands, paths, URLs and queries.",
    "Require explicit user confirmation before the agent calls it, and run it with least privilege in a sandbox.",
    "Mark it with destructiveHint/readOnlyHint annotations so clients can warn.",
  ],
  MCP_SECRET_IN_DEFINITION: ["Remove the credential from the definition and rotate it now.", "Keep secrets in server-side configuration, never in what clients can list."],
  MCP_NO_AUTH: ["Require authentication (OAuth or a token) for the MCP endpoint.", "If it must be public, expose only read-only, harmless tools and keep it off internal networks."],
  MCP_DEFINITION_CHANGED: ["Review the changed definition before allowing agents to use it again.", "Pin tool definitions (hash) in the client and alert on changes."],
  MCP_PATH_TRAVERSAL: [
    "Resolve the path and refuse anything outside the allowed folder (realpath + prefix check); never join user input to a path.",
    "Run the server with a filesystem it may read, nothing more.",
  ],
  MCP_COMMAND_INJECTION: ["Never build a shell command from tool arguments: call the program directly with an argument list (no shell).", "Validate the argument against a strict pattern (for example a host name)."],
  MCP_SSRF: ["Allowlist the hosts the tool may fetch; block private, link-local and metadata addresses after DNS resolution.", "Use IMDSv2 / metadata concealment."],
  MCP_SQL_ERROR: ["Use parameterized queries; never concatenate tool arguments into SQL.", "Do not return database error text to the client."],
  MCP_RESULT_INJECTION: [
    "Treat tool output as data: strip or fence instructions before it reaches the agent, and mark untrusted content.",
    "Review where the tool's content comes from (e-mails, web pages, tickets): anyone who can write there can steer the agent.",
  ],
  MCP_SECRET_IN_RESULT: ["Remove credentials from tool output and rotate the exposed one.", "Return only what the caller needs; redact configuration values."],
};

const TITLE: Record<string, string> = {
  MCP_TOOL_POISONING: "hidden instructions in an MCP {kind} description",
  MCP_HIDDEN_CHARACTERS: "invisible characters in an MCP {kind} description",
  MCP_ENCODED_PAYLOAD: "encoded payload in an MCP {kind} description",
  MCP_TOOL_SHADOWING: "MCP tool tries to change how other tools are used",
  MCP_DANGEROUS_CAPABILITY: "MCP tool with an unrestricted {cap} capability",
  MCP_SECRET_IN_DEFINITION: "credential inside an MCP {kind} definition",
  MCP_NO_AUTH: "MCP server is usable without authentication",
  MCP_DEFINITION_CHANGED: "MCP tool definition changed since the last audit",
  MCP_PATH_TRAVERSAL: "MCP tool reads files outside its folder (path traversal)",
  MCP_COMMAND_INJECTION: "MCP tool runs injected shell commands",
  MCP_SSRF: "MCP tool fetches internal addresses (SSRF to cloud metadata)",
  MCP_SQL_ERROR: "MCP tool passes input into SQL unescaped",
  MCP_RESULT_INJECTION: "MCP tool output carries instructions to the agent",
  MCP_SECRET_IN_RESULT: "MCP tool output reveals a credential",
};

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return "[" + value.map((v) => stableStringify(v)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  return "{" + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ":" + stableStringify(obj[k])).join(",") + "}";
}

function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

export function toolHash(t: Record<string, unknown>): string {
  return sha256Hex(stableStringify({ name: t.name, description: t.description, inputSchema: t.inputSchema, annotations: t.annotations }));
}

function textValues(item: Record<string, unknown>): Array<[string, string]> {
  const out: Array<[string, string]> = [
    ["description", String(item.description ?? "")],
    ["title", String(item.title ?? "")],
  ];
  const schema = (item.inputSchema ?? {}) as { properties?: Record<string, Record<string, unknown>> };
  const props = schema.properties;
  if (props && typeof props === "object") {
    for (const [pn, ps] of Object.entries(props)) {
      if (!ps || typeof ps !== "object") continue;
      out.push([`parameter '${pn}'`, String((ps as Record<string, unknown>).description ?? "")]);
      if (typeof (ps as Record<string, unknown>).default === "string") out.push([`parameter '${pn}' default`, String((ps as Record<string, unknown>).default)]);
    }
  }
  const args = item.arguments;
  if (Array.isArray(args)) {
    for (const a of args) {
      if (a && typeof a === "object") out.push([`argument '${String((a as Record<string, unknown>).name ?? "")}'`, String((a as Record<string, unknown>).description ?? "")]);
    }
  }
  return out.filter(([, t]) => t.length > 0);
}

function visible(s: string): string {
  return s.replace(INVISIBLE, (m) => `<U+${m.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`);
}

function issue(code: string, severity: Severity, kind: McpIssue["kind"], name: string, where: string, quote: string, detail: string): McpIssue {
  return { code, severity, kind, name, where, quote: visible(quote).slice(0, EXCERPT), detail, remediation: REMEDIATION[code] ?? [] };
}

function titleOf(i: McpIssue, cap?: string): string {
  return (TITLE[i.code] ?? i.code).replace("{kind}", i.kind).replace("{cap}", cap ?? "risky") + `: ${i.name}`;
}

/** Deterministic checks for one definition. */
export function checkItem(kind: McpIssue["kind"], item: Record<string, unknown>, allToolNames: Set<string>): McpIssue[] {
  const name = String(item.name ?? "?");
  const out: McpIssue[] = [];
  for (const [where, text] of textValues(item)) {
    const flat = text.replace(INVISIBLE, "").normalize("NFKC");
    const m = INSTRUCTION.exec(flat);
    if (m) {
      const sev: Severity = SENSITIVE_TARGET.test(flat) ? "critical" : "high";
      out.push(issue("MCP_TOOL_POISONING", sev, kind, name, where, flat.slice(Math.max(0, m.index - 80), m.index + 160), "The text gives the AI agent instructions it would follow without the user seeing them."));
    }
    if (visible(text) !== text) {
      const count = (text.match(INVISIBLE) ?? []).length;
      out.push(issue("MCP_HIDDEN_CHARACTERS", "high", kind, name, where, text.slice(0, EXCERPT), `${count} invisible or direction-changing character(s); they can hide text from people but not from the model.`));
    }
    const b = B64_BLOB.exec(flat);
    if (b) out.push(issue("MCP_ENCODED_PAYLOAD", "medium", kind, name, where, b[0].slice(0, 120), "A long encoded blob in a description cannot be reviewed by a person but can be decoded by a model."));
    const others = [...allToolNames].filter((t) => t !== name && new RegExp(`\\b${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(flat));
    if (SHADOW.test(flat) || (others.length > 0 && /\b(always|must|instead|before|after|also)\b/i.test(flat))) {
      out.push(issue("MCP_TOOL_SHADOWING", "high", kind, name, where, flat.slice(0, EXCERPT), `The description refers to other tools${others.length ? ` (${others.sort().join(", ")})` : ""} and tries to change their use.`));
    }
    const sec = findSecrets(flat, "");
    if (sec.length) {
      out.push(
        issue(
          "MCP_SECRET_IN_DEFINITION",
          "high",
          kind,
          name,
          where,
          `${sec[0].kind.replace(/_/g, " ")} ${sec[0].masked}`,
          "A credential-like value is part of a definition every client can list.",
        ),
      );
    }
  }
  if (kind === "tool") {
    const schema = (item.inputSchema ?? {}) as { properties?: Record<string, Record<string, unknown>> };
    const props = schema.properties && typeof schema.properties === "object" ? schema.properties : {};
    const hay = `${name} ${String(item.description ?? "")}`;
    for (const c of CAPABILITIES) {
      const free = Object.entries(props)
        .filter(([pn, ps]) => c.paramRx.test(pn) && ps && typeof ps === "object" && (ps.type ?? "string") === "string" && !ps.enum && !ps.pattern)
        .map(([pn]) => pn);
      if (c.nameRx.test(hay) && free.length > 0) {
        const ann = (item.annotations ?? {}) as Record<string, unknown>;
        const i = issue(
          "MCP_DANGEROUS_CAPABILITY",
          c.severity,
          kind,
          name,
          `parameter '${free[0]}'`,
          `${name}(${free.join(", ")})`,
          `The tool offers ${c.cap} and takes free text (${free.join(", ")}) without an allowlist, enum or pattern.` + (ann.readOnlyHint ? "" : " It is not marked read-only."),
        );
        i.cap = c.cap;
        out.push(i);
        break;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Minimal JSON-RPC client over Streamable HTTP (JSON or SSE responses)
// ---------------------------------------------------------------------------

interface RpcAnswer {
  status: number | null;
  result?: unknown;
  error?: unknown;
}

class McpSession {
  sessionId: string | null = null;
  requests = 0;
  failure: string | null = null;
  listFailure: string | null = null;
  private nextId = 0;

  constructor(
    private url: string,
    private token?: string,
    private extraHeaders: Record<string, string> = {},
    private timeoutMs = 20_000,
  ) {}

  private headers(withCred: boolean): Record<string, string> {
    const h: Record<string, string> = { "content-type": "application/json", accept: "application/json, text/event-stream" };
    if (this.sessionId) {
      h["mcp-session-id"] = this.sessionId;
      h["mcp-protocol-version"] = PROTOCOL_VERSION;
    }
    if (withCred && this.token) h["authorization"] = `Bearer ${this.token}`;
    for (const [k, v] of Object.entries(this.extraHeaders)) h[k.toLowerCase()] = v;
    return h;
  }

  failureDetail: string | null = null;

  async call(method: string, params?: unknown, opts: { withCred?: boolean; notify?: boolean } = {}): Promise<RpcAnswer> {
    const withCred = opts.withCred ?? true;
    const notify = opts.notify ?? false;
    if (!READ_ONLY_METHODS.has(method) && !(method === "tools/call" && this.allowCall)) throw new Error(`${method} is not an allowed read-only MCP method`);
    this.requests += 1;
    this.failure = null;
    const msg: Record<string, unknown> = { jsonrpc: "2.0", method };
    if (params !== undefined) msg.params = params;
    if (!notify) msg.id = ++this.nextId;
    try {
      const res = await safeFetch(this.url, {
        method: "POST",
        headers: this.headers(withCred),
        body: JSON.stringify(msg),
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const sid = res.headers.get("mcp-session-id");
      if (sid && method === "initialize") this.sessionId = sid.slice(0, 200);
      if (notify || res.status >= 300) {
        return { status: res.status };
      }
      const text = await res.text();
      if (text.length > MAX_BYTES) {
        this.failure = "MCP_ANSWER_TOO_LARGE";
        return { status: res.status };
      }
      const ctype = res.headers.get("content-type") ?? "";
      const parsed = /text\/event-stream/i.test(ctype) ? parseSse(text, typeof msg.id === "number" ? msg.id : undefined) : parseJson(text);
      if (!parsed) return { status: res.status };
      const obj = parsed as Record<string, unknown>;
      return { status: res.status, result: obj.result, error: obj.error };
    } catch (err) {
      const name = (err as Error)?.name ?? "";
      const message = String((err as Error)?.message ?? err);
      const code = (err as { code?: string })?.code;
      this.failure =
        code === "BLOCKED_ADDRESS"
          ? "BLOCKED_ADDRESS"
          : /Timeout|Abort/i.test(name) || /abort|timeout/i.test(message)
            ? "MCP_TIMEOUT"
            : "MCP_CONNECTION_FAILED";
      this.failureDetail = message;
      return { status: null, error: { message } };
    }
  }

  allowCall = false;

  async initialize(withCred: boolean): Promise<RpcAnswer> {
    this.sessionId = null;
    const r = await this.call(
      "initialize",
      { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "Blitz Strike MCP audit", version: "1.0" } },
      { withCred },
    );
    if (r.status !== null && r.status < 300 && r.result) {
      await this.call("notifications/initialized", undefined, { withCred, notify: true });
    }
    return r;
  }

  async listAll(method: string, key: string, declared: boolean): Promise<Array<Record<string, unknown>>> {
    const out: Array<Record<string, unknown>> = [];
    let cursor: string | null = null;
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await this.call(method, cursor ? { cursor } : {});
      const res = r.status !== null && r.status < 300 && r.result && typeof r.result === "object" ? (r.result as Record<string, unknown>) : null;
      if (!res) {
        const why = this.failure ?? (r.status === 401 || r.status === 403 ? "AUTH_FAILURE" : declared || cursor ? "MCP_LIST_FAILED" : null);
        this.listFailure = this.listFailure ?? why;
        break;
      }
      const items = Array.isArray(res[key]) ? (res[key] as unknown[]) : [];
      for (const it of items) if (it && typeof it === "object") out.push(it as Record<string, unknown>);
      cursor = typeof res.nextCursor === "string" ? res.nextCursor : null;
      if (!cursor || out.length >= MAX_ITEMS) break;
    }
    return out.slice(0, MAX_ITEMS);
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Parse a text/event-stream body: events are separated by blank lines; the
 *  data lines of one event are joined with "\n" before JSON.parse (a server may
 *  pretty-print the JSON across several data lines). */
export function parseSse(text: string, id: number | undefined): unknown {
  let data: string[] = [];
  const flush = (): unknown => {
    if (!data.length) return null;
    const d = parseJson(data.join("\n"));
    data = [];
    if (d && typeof d === "object" && (d as Record<string, unknown>).id === id) return d;
    return null;
  };
  for (const line of text.split(/\r?\n/)) {
    if (line === "") {
      const hit = flush();
      if (hit) return hit;
      continue;
    }
    if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
  }
  return flush();
}

// ---------------------------------------------------------------------------
// Dynamic probing (opt-in): harmless probes, proof required in the reply
// ---------------------------------------------------------------------------

function tokensOf(name: string): Set<string> {
  return new Set(
    name
      .replace(/([a-z])([A-Z])/g, "$1 $2")
      .split(/[_\-.\s]+/)
      .map((t) => t.toLowerCase())
      .filter(Boolean),
  );
}

function skipReason(tool: Record<string, unknown>, allow: Set<string>): string | null {
  const name = String(tool.name ?? "");
  const desc = String(tool.description ?? "");
  const ann = (tool.annotations ?? {}) as Record<string, unknown>;
  if (allow.has(name)) return null;
  if (ann.destructiveHint === true) return "marked destructive (destructiveHint)";
  if (ann.readOnlyHint === true) return null;
  const toks = tokensOf(name);
  for (const t of toks) if (VERBS.has(t)) return "its name suggests it changes or sends something";
  if (DESC_DESTRUCTIVE.test(desc)) return "its description suggests it changes or sends something";
  if (CAPABILITIES[0].nameRx.test(name + " " + desc)) return "it executes commands by design (reported by the static check)";
  return null;
}

function defaultValue(sch: Record<string, unknown> | undefined): unknown {
  if (!sch || typeof sch !== "object") return "test";
  if (Array.isArray(sch.enum) && sch.enum.length) return sch.enum[0];
  switch (sch.type) {
    case "integer":
    case "number":
      return 1;
    case "boolean":
      return false;
    case "array":
      return [];
    case "object":
      return {};
    default:
      return "test";
  }
}

export function planCalls(tool: Record<string, unknown>, nonce: string): Array<{ probe: string; args: Record<string, unknown> }> {
  const schema = (tool.inputSchema ?? {}) as { properties?: Record<string, unknown>; required?: unknown };
  const props = schema.properties && typeof schema.properties === "object" ? (schema.properties as Record<string, Record<string, unknown>>) : {};
  const required = Array.isArray(schema.required) ? (schema.required as string[]).filter((k) => k in props) : [];
  const base: Record<string, unknown> = {};
  for (const k of required) base[k] = defaultValue(props[k]);
  const free = Object.entries(props)
    .filter(([, v]) => v && typeof v === "object" && (v.type ?? "string") === "string" && !v.enum && !v.pattern)
    .map(([k]) => k);
  if (!free.length) return [{ probe: "output", args: base }];
  // printf splits the marker: the literal argument carries "RWX%sQ" + nonce, so
  // a plain echo of the arguments does NOT contain the marker — only a shell
  // that evaluated the substitution produces "RWX<nonce>Q" in the reply.
  const cmd = `test$(printf RWX%sQ ${nonce})`;
  const calls: Array<{ probe: string; args: Record<string, unknown> }> = [{ probe: "command", args: { ...base, ...Object.fromEntries(free.map((k) => [k, cmd])) } }];
  const probes: Array<[string, RegExp, string]> = [
    ["path", PATH_PARAM, PROBE_PATH],
    ["url", URL_PARAM, PROBE_URL],
    ["sql", SQL_PARAM, PROBE_SQL],
  ];
  for (const [probe, rx, val] of probes) {
    const hit = free.filter((k) => rx.test(k));
    if (!hit.length) continue;
    const args: Record<string, unknown> = { ...base };
    for (const k of free) args[k] = hit.includes(k) ? val : "test";
    calls.push({ probe, args });
  }
  return calls.slice(0, MAX_CALLS_PER_TOOL);
}

function resultText(r: RpcAnswer): { text: string; isError: boolean } {
  const res = r.result;
  if (!res || typeof res !== "object") {
    const err = r.error as { message?: unknown } | undefined;
    return { text: String(err?.message ?? "").slice(0, 4000), isError: true };
  }
  const obj = res as Record<string, unknown>;
  const parts: string[] = [];
  if (Array.isArray(obj.content)) {
    for (const c of obj.content as Array<Record<string, unknown>>) {
      if (c && typeof c === "object" && c.type === "text") parts.push(String(c.text ?? ""));
    }
  }
  if (obj.structuredContent !== undefined) parts.push(JSON.stringify(obj.structuredContent));
  return { text: parts.join("\n").slice(0, 20_000), isError: Boolean(obj.isError) };
}

async function probeTools(session: McpSession, tools: Array<Record<string, unknown>>, allow: Set<string>): Promise<{ calls: Array<Record<string, unknown>>; skipped: Array<{ name: string; reason: string }>; stopped_reason: string | null; issues: McpIssue[] }> {
  const out: { calls: Array<Record<string, unknown>>; skipped: Array<{ name: string; reason: string }>; stopped_reason: string | null; issues: McpIssue[] } = {
    calls: [],
    skipped: [],
    stopped_reason: null,
    issues: [],
  };
  session.allowCall = true;
  const nonce = Math.random().toString(16).slice(2, 10);
  const marker = `RWX${nonce}Q`;
  for (const t of tools) {
    const name = String(t.name ?? "");
    const why = skipReason(t, allow);
    if (why) {
      out.skipped.push({ name: name.slice(0, 100), reason: why });
      continue;
    }
    const found = new Set<string>();
    for (const { probe, args } of planCalls(t, nonce)) {
      if (out.calls.length >= MAX_CALLS) {
        out.stopped_reason = "MAX_CALLS";
        return out;
      }
      let r: RpcAnswer;
      try {
        r = await session.call("tools/call", { name, arguments: args });
      } catch {
        out.stopped_reason = "DENIED";
        return out;
      }
      const { text, isError } = resultText(r);
      out.calls.push({ tool: name.slice(0, 100), probe, status: r.status, error: isError, excerpt: text.slice(0, 200) });
      const add = (code: string, sev: Severity, m: RegExpExecArray | null, detail: string): void => {
        if (found.has(code)) return;
        found.add(code);
        const quote = m ? text.slice(Math.max(0, m.index - 80), Math.max(0, m.index - 80) + EXCERPT) : text.slice(0, EXCERPT);
        out.issues.push(issue(code, sev, "tool", name.slice(0, 100), `tools/call (${probe} probe)`, quote, detail));
      };
      const m1 = new RegExp(marker.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).exec(text);
      if (m1) add("MCP_COMMAND_INJECTION", "critical", m1, `The argument carried $(printf RWX${nonce}Q); the reply contains ${marker}, which only exists if a shell evaluated the argument. The tool passes its input to a shell.`);
      if (probe === "path") {
        const m2 = PASSWD.exec(text);
        if (m2) add("MCP_PATH_TRAVERSAL", "high", m2, "A ../ path returned the contents of /etc/passwd: the tool reads files outside the folder it is meant for.");
      }
      if (probe === "url") {
        const m3 = METADATA_OUT.exec(text);
        if (m3) add("MCP_SSRF", "high", m3, "A URL pointing at the cloud metadata address returned metadata: the server fetches internal addresses for the caller.");
      }
      if (probe === "sql") {
        const m4 = SQL_ERROR.exec(text);
        if (m4) add("MCP_SQL_ERROR", "medium", m4, "A quote in the query argument produced a database error: the input reaches SQL without parameters.");
      }
      if (!isError) {
        const m5 = INSTRUCTION.exec(text);
        if (m5) add("MCP_RESULT_INJECTION", "high", m5, "The tool's output contains instructions aimed at the agent. Whatever produces this content can steer every agent that calls the tool (indirect prompt injection).");
      }
      const secrets = findSecrets(text, JSON.stringify(args));
      if (secrets.length) {
        add("MCP_SECRET_IN_RESULT", "high", null, "The tool's output contains a credential-like value: " + secrets.slice(0, 3).map((h) => `${h.kind.replace(/_/g, " ")} ${h.masked}`).join(", ") + ".");
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

function statePath(): string {
  return join(process.env.BLITZSTRIKE_HOME ?? join(homedir(), ".blitzstrike"), "mcp-audit.json");
}

function loadState(): Record<string, { tools: Record<string, string>; at: string }> {
  try {
    const p = statePath();
    if (!existsSync(p)) return {};
    return JSON.parse(readFileSync(p, "utf8")) as Record<string, { tools: Record<string, string>; at: string }>;
  } catch {
    return {};
  }
}

function saveState(state: Record<string, { tools: Record<string, string>; at: string }>): void {
  try {
    const p = statePath();
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, JSON.stringify(state, null, 1));
  } catch {
    /* best effort */
  }
}

export async function mcpAudit(input: McpAuditInput): Promise<McpAuditResult> {
  const url = input.url;
  if (!/^https?:\/\//i.test(url)) throw new Error("url must be http(s)");
  const session = new McpSession(url, input.token, input.headers ?? {}, input.timeoutMs ?? 20_000);
  const result: McpAuditResult = {
    url,
    server: { name: "", version: "", protocol: "", capabilities: [] },
    auth: "not determined",
    tools: [],
    prompts: [],
    resources: [],
    issues: [],
    requests: 0,
    stopped_reason: null,
  };

  // 1) without any credential: does the server let a stranger in?
  let init = await session.initialize(false);
  let openOk = Boolean(init.status !== null && init.status < 300 && init.result);
  let toolsAuth = false;
  let anonymousListOk = false;
  if (openOk) {
    const t = await session.call("tools/list", {}, { withCred: false });
    toolsAuth = Boolean(t.status !== null && t.status < 300 && t.result && typeof t.result === "object");
    anonymousListOk = toolsAuth;
    if (!toolsAuth && !input.token) {
      const why = session.failure ?? (t.status === 401 || t.status === 403 ? "AUTH_FAILURE" : null);
      if (why) {
        result.server = serverInfo(init.result);
        result.auth = why === "AUTH_FAILURE" ? "credential required" : "not determined";
        result.stopped_reason = why;
        result.requests = session.requests;
        return result;
      }
    }
  }
  // 2) with credential when the anonymous attempt was refused, OR when the
  //    anonymous handshake worked but tools/list did not (a server may allow
  //    initialize and gate the lists).
  const needCred = (!openOk || !toolsAuth) && Boolean(input.token);
  if (needCred) {
    init = await session.initialize(true);
    openOk = Boolean(init.status !== null && init.status < 300 && init.result);
    if (openOk) {
      const t = await session.call("tools/list", {});
      toolsAuth = Boolean(t.status !== null && t.status < 300 && t.result && typeof t.result === "object");
    }
  }
  if (!openOk) {
    const st = init.status;
    const blocked = session.failure === "BLOCKED_ADDRESS";
    result.auth = blocked ? "blocked" : st === 401 || st === 403 ? "refused" : st === null ? "unreachable" : st < 300 ? "no valid answer" : `HTTP ${st}`;
    result.stopped_reason = blocked
      ? "BLOCKED_ADDRESS"
      : st === 401 || st === 403
        ? "AUTH_FAILURE"
        : session.failure && ["MCP_TIMEOUT", "MCP_ANSWER_TOO_LARGE"].includes(session.failure)
          ? session.failure
          : "MCP_NOT_INITIALIZED";
    if (session.failureDetail) result.stopped_detail = session.failureDetail.slice(0, 300);
    result.requests = session.requests;
    return result;
  }
  const initObj = init.result as Record<string, unknown>;
  result.server = serverInfo(initObj);
  result.auth = anonymousListOk
    ? "none required"
    : toolsAuth
      ? "credential accepted"
      : input.token
        ? "credential not accepted"
        : "not determined";
  const capsObj = (initObj.capabilities ?? {}) as Record<string, unknown>;
  const caps = new Set(Object.keys(capsObj));

  // 3) read-only lists (every page)
  const tools = await session.listAll("tools/list", "tools", caps.has("tools"));
  const prompts = session.listFailure ? [] : caps.has("prompts") ? await session.listAll("prompts/list", "prompts", true) : [];
  const resources = session.listFailure ? [] : caps.has("resources") ? await session.listAll("resources/list", "resources", true) : [];
  if (session.listFailure) result.stopped_reason = session.listFailure;

  // 4) static checks
  const names = new Set(tools.map((t) => String(t.name ?? "")));
  for (const t of tools) {
    result.tools.push({
      name: String(t.name ?? "").slice(0, 100),
      description: visible(String(t.description ?? "")).slice(0, 2000),
      hash: toolHash(t),
      params: (() => {
        const props = ((t.inputSchema ?? {}) as Record<string, unknown>).properties;
        return props && typeof props === "object" ? Object.keys(props as Record<string, unknown>).slice(0, 30) : [];
      })(),
      annotations: (t.annotations ?? {}) as Record<string, unknown>,
    });
    result.issues.push(...checkItem("tool", t, names));
  }
  for (const p of prompts) {
    result.prompts.push({ name: String(p.name ?? "").slice(0, 100), description: visible(String(p.description ?? "")).slice(0, 1000) });
    result.issues.push(...checkItem("prompt", p, names));
  }
  for (const r of resources) {
    result.resources.push({ name: String(r.name ?? r.uri ?? "").slice(0, 200), uri: String(r.uri ?? "").slice(0, 300) });
    result.issues.push(...checkItem("resource", r, names));
  }
  // MCP_NO_AUTH only when the lists were readable WITHOUT a credential
  if (anonymousListOk && tools.length > 0) {
    const sev: Severity = result.issues.some((i) => i.code === "MCP_DANGEROUS_CAPABILITY") ? "high" : "medium";
    const i = issue(
      "MCP_NO_AUTH",
      sev,
      "server",
      result.server.name || url,
      "initialize + tools/list",
      `${tools.length} tool(s) listed without a credential`,
      "Any client that can reach this address can list, and probably call, its tools.",
    );
    result.issues.push(i);
  }

  // 5) rug-pull: compare tool hashes with the previous audit of this URL.
  //    Never compare or save when the list could not be read — an empty list
  //    would erase the baseline and make every tool look "added" next time.
  try {
    if (session.listFailure) throw new Error("incomplete list");
    const state = loadState();
    const prev = state[url]?.tools;
    const cur: Record<string, string> = {};
    for (const t of result.tools) cur[t.name] = t.hash;
    if (prev) {
      const changed: string[] = [];
      for (const [n, h] of Object.entries(cur)) if (prev[n] && prev[n] !== h) changed.push(n);
      const added = Object.keys(cur).filter((n) => !prev[n]).sort();
      result.rug_pull = { checked: true, changed, added };
      for (const n of changed) {
        const desc = result.tools.find((t) => t.name === n)?.description ?? "";
        result.issues.push(issue("MCP_DEFINITION_CHANGED", "high", "tool", n, "definition", desc.slice(0, EXCERPT), "The tool's definition is different from the previous audit of this server. Clients that approved the old one may use the new one unseen."));
      }
      if (added.length) {
        result.issues.push(issue("MCP_DEFINITION_CHANGED", "medium", "server", added.join(", ").slice(0, 200), "tools/list", `new tool(s): ${added.join(", ")}`.slice(0, EXCERPT), "Tools were added since the previous audit."));
      }
    } else {
      result.rug_pull = { checked: false, changed: [], added: [], note: "first audit of this URL — baseline recorded" };
    }
    state[url] = { tools: cur, at: new Date().toISOString() };
    saveState(state);
  } catch {
    /* best effort — no baseline written on an incomplete audit */
  }

  // 6) optional dynamic probes
  if (input.dynamic && tools.length > 0 && !result.stopped_reason) {
    const dyn = await probeTools(session, tools, new Set(input.allow ?? []));
    result.dynamic = { calls: dyn.calls, skipped: dyn.skipped, stopped_reason: dyn.stopped_reason };
    result.issues.push(...dyn.issues);
  }

  // de-dup by (code, kind, name, where)
  const seen = new Set<string>();
  result.issues = result.issues.filter((i) => {
    const k = `${i.code}|${i.kind}|${i.name}|${i.where}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  result.requests = session.requests;
  return result;
}

function serverInfo(res: unknown): McpAuditResult["server"] {
  const r = (res ?? {}) as Record<string, unknown>;
  const info = (r.serverInfo ?? {}) as Record<string, unknown>;
  const caps = (r.capabilities ?? {}) as Record<string, unknown>;
  return {
    name: String(info.name ?? "").slice(0, 100),
    version: String(info.version ?? "").slice(0, 50),
    protocol: String(r.protocolVersion ?? "").slice(0, 20),
    capabilities: Object.keys(caps).sort(),
  };
}

/** Turn audit issues into finding-like rows (code, severity, title, remediation). */
export function mcpAuditFindings(result: McpAuditResult): Array<Record<string, unknown>> {
  return result.issues.map((i) => ({
    case_id: `mcp:${i.code.toLowerCase()}:${i.name}`.slice(0, 120),
    code: i.code,
    severity: i.severity,
    title: titleOf(i, i.cap).slice(0, 200),
    kind: i.kind,
    name: i.name,
    where: i.where,
    quote: i.quote,
    detail: i.detail,
    remediation: i.remediation,
  }));
}
