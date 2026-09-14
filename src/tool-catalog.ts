/** Tool catalog — the runtime registry of Blitz's own MCP tools.
 *
 *  Every registerTool call passes { title, description, inputSchema } (a Zod raw
 *  shape). The wrapper (tool-runtime.ts) feeds that config here, so we get a
 *  queryable catalog without hard-coding 200 descriptions:
 *    - compact signature   name(req:str, opt?:num)
 *    - one-line summary    (compact mode / search result)
 *    - full description + per-param docs (tool_help)
 *    - action class + risk (tool-risk.ts)
 *    - BM25/trigram search (text-search.ts)
 */
import { classifyTool } from "./tool-risk.js";
import type { ActionClass, RiskClass } from "./tool-risk.js";
import { searchDocs } from "./text-search.js";

export interface ToolParam {
  name: string;
  type: string;
  required: boolean;
  description?: string;
}

export interface ToolMeta {
  name: string;
  title: string;
  description: string;
  params: ToolParam[];
  signature: string;
  action: ActionClass;
  risk: RiskClass;
  actionful: boolean;
  source: "override" | "inferred";
}

const registry = new Map<string, ToolMeta>();

function unwrap(schema: unknown): { inner: any; optional: boolean } {
  let s: any = schema;
  let optional = false;
  for (let guard = 0; guard < 10 && s && s._zod && s._zod.def; guard++) {
    const t = s._zod.def.type;
    if (t === "optional" || t === "nullable" || t === "default" || t === "prefault" || t === "nonoptional") {
      optional = true;
      s = s._zod.def.innerType;
      continue;
    }
    break;
  }
  return { inner: s, optional };
}

const KIND_MAP: Record<string, string> = {
  string: "str",
  number: "num",
  bigint: "num",
  boolean: "bool",
  array: "list",
  object: "obj",
  enum: "enum",
  literal: "lit",
  union: "union",
  record: "map",
  any: "any",
  unknown: "any",
};

function zodKind(schema: unknown): string {
  const { inner } = unwrap(schema);
  const t: string = inner?._zod?.def?.type ?? "any";
  if (t === "array") return `${zodKind(inner._zod.def.element)}[]`;
  return KIND_MAP[t] ?? t;
}

function paramOf(name: string, schema: unknown): ToolParam {
  const s: any = schema;
  const { optional } = unwrap(schema);
  const required = typeof s?.isOptional === "function" ? !s.isOptional() : !optional;
  const description = typeof s?.description === "string" ? s.description : undefined;
  return { name, type: zodKind(schema), required, description };
}

export function buildParams(inputSchema: unknown): ToolParam[] {
  if (!inputSchema || typeof inputSchema !== "object") return [];
  const raw = inputSchema as Record<string, unknown>;
  // A ZodObject carries its shape in _zod.def.shape; a raw shape is the object itself.
  const shape = (raw as any)?._zod?.def?.shape ?? raw;
  if (!shape || typeof shape !== "object") return [];
  return Object.entries(shape as Record<string, unknown>).map(([k, v]) => paramOf(k, v));
}

export function buildSignature(name: string, params: ToolParam[]): string {
  const parts = params.map((p) => `${p.name}${p.required ? "" : "?"}:${p.type}`);
  return `${name}(${parts.join(", ")})`;
}

/** Register (or refresh) a tool's metadata from its registerTool config. */
export function registerToolMeta(name: string, config: unknown): ToolMeta {
  const cfg = (config ?? {}) as { title?: unknown; description?: unknown; inputSchema?: unknown };
  const description = typeof cfg.description === "string" ? cfg.description : "";
  const title = typeof cfg.title === "string" ? cfg.title : name;
  const params = buildParams(cfg.inputSchema);
  const risk = classifyTool(name);
  const meta: ToolMeta = {
    name,
    title,
    description,
    params,
    signature: buildSignature(name, params),
    action: risk.action,
    risk: risk.risk,
    actionful: risk.actionful,
    source: risk.source,
  };
  registry.set(name, meta);
  return meta;
}

export function getToolMeta(name: string): ToolMeta | undefined {
  return registry.get(name);
}

export function listToolMeta(): ToolMeta[] {
  return Array.from(registry.values());
}

export function resetToolRegistry(): void {
  registry.clear();
}

/**
 * Compact mode helper: drop per-parameter `description` strings from a Zod raw
 * shape (validation is untouched). Only the common optional/nullable wrappers
 * are rebuilt — every other schema is cloned via `.describe(undefined)`.
 */
export function stripZodDescriptions(shape: unknown): unknown {
  if (!shape || typeof shape !== "object" || (shape as { _zod?: unknown })._zod) return shape;
  const out: Record<string, unknown> = {};
  for (const [key, schema] of Object.entries(shape as Record<string, unknown>)) out[key] = stripOne(schema);
  return out;
}

function stripOne(schema: unknown): unknown {
  if (!schema || typeof schema !== "object") return schema;
  let s: any = schema;
  if (typeof s.describe === "function" && s.description !== undefined) s = s.describe(undefined);
  const def = s?._zod?.def;
  if (!def) return s;
  if (def.type === "optional" || def.type === "nullable") {
    const inner = stripOne(def.innerType);
    if (inner !== def.innerType) {
      s = def.type === "optional" ? (inner as { optional: () => unknown }).optional() : (inner as { nullable: () => unknown }).nullable();
    }
  }
  return s;
}

/** ≤110-char one-liner used by compact mode and search results. */
export function compactOneLiner(meta: ToolMeta): string {
  const text = (meta.description || meta.title || meta.name).replace(/\s+/g, " ").trim();
  if (!text) return meta.name;
  const sentence = text.split(/(?<=[.!?])\s/)[0] ?? text;
  let out = sentence.length ? sentence : text;
  if (out.length > 110) out = out.slice(0, 107).replace(/\s+\S*$/, "") + "…";
  return out;
}

export interface ToolSearchHit {
  name: string;
  signature: string;
  risk: RiskClass;
  action: ActionClass;
  score: number;
  summary: string;
}

/** Ranked search over the registered tools (BM25 + trigram + synonyms). */
export function toolSearch(query: string, k = 8): Record<string, unknown> {
  const metas = listToolMeta();
  const q = (query ?? "").trim();
  if (!metas.length) return { query: q, count: 0, total_tools: 0, matches: [], hint: "no tools registered yet" };
  if (q === "*" || q === "") {
    return {
      query: "*",
      total_tools: metas.length,
      tools: metas
        .map((m) => ({ signature: m.signature, risk: m.risk, action: m.action }))
        .sort((a, b) => a.signature.localeCompare(b.signature)),
    };
  }
  const docs = metas.map((m) => ({ id: m.name, text: `${m.name} ${m.title} ${m.description}` }));
  const hits = searchDocs(docs, q, Math.max(1, Math.min(50, k)));
  const byName = new Map(metas.map((m) => [m.name, m]));
  const matches: ToolSearchHit[] = hits
    .map((h) => {
      const m = byName.get(h.id)!;
      return { name: m.name, signature: m.signature, risk: m.risk, action: m.action, score: h.score, summary: compactOneLiner(m) };
    })
    .sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  return { query: q, count: matches.length, total_tools: metas.length, matches };
}

/** Full documentation for one tool (full description + params + risk). */
export function toolHelp(name: string): Record<string, unknown> {
  const q = (name ?? "").trim();
  if (!q) return { found: false, error: "pass a tool name (use tool_search to find one)" };
  const meta = registry.get(q);
  if (meta) {
    return {
      found: true,
      name: meta.name,
      title: meta.title,
      signature: meta.signature,
      action: meta.action,
      actionful: meta.actionful,
      risk: meta.risk,
      classification: meta.source,
      description: meta.description,
      params: meta.params,
    };
  }
  const docs = listToolMeta().map((m) => ({ id: m.name, text: `${m.name} ${m.title} ${m.description}` }));
  const suggestions = searchDocs(docs, q, 5).map((h) => h.id);
  return { found: false, query: q, suggestions };
}
