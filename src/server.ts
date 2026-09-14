/** BlitzStrike MCP server — registers all tools against the MCP SDK.
 *
 * 3-tier toolbelt:
 *   BLITZ     — fast attack-surface triage (blitz_scan, blitz_file)
 *   EAGLE-EYE — source-to-sink trace (eagle_eye, eagle_grep, enrich_scan)
 *   STRIKE    — verify + recon + orchestrate (strike_verify, scope_check,
 *               run_engagement, list_chains, fofa_search, nvd_lookup)
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { safeFetch } from "./safefetch.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import {
  scanFile,
  traceFunction,
  grepInFunctions,
  iterSourceFiles,
} from "./scanner.js";
import { reviewHarness } from "./review-harness.js";
import { fofaSearch, nvdLookup } from "./recon.js";
import {
  scopeCheck,
  enrichScan,
  runEngagement,
  runLiveEngagement,
  runAutonomous,
  listChains,
  formatStatus,
  formatPlanChecklist,
  classifyTarget,
} from "./orchestrator.js";
import { buildPlan, computeGuidance } from "./orchestration.js";
import { decomposeBatches, retryPattern, worktree, watchdog, compactState } from "./ops.js";
import { taskStart, taskCheckpoint, taskStatus, taskResume } from "./tasks.js";
import {
  toolLookup,
  listTools,
  skillLookup,
  listSkills,
  readSkill,
  ensureTool,
  toolForHint,
  runCatalogTool,
  installAllTools,
} from "./catalog.js";
import { researchHeaders } from "./http.js";
import {
  remember as _remember,
  memoryLookup as _memoryLookup,
  listMemory as _listMemory,
  forget as _forget,
  type MemoryType,
} from "./memory.js";
import {
  findManual as _findManual,
  listManuals as _listManuals,
  readPlaybook as _readPlaybook,
  listPlaybooks as _listPlaybooks,
} from "./manuals.js";
import {
  detectWaf as _detectWaf,
  techCorrelation as _techCorrelation,
  cveCorrelation as _cveCorrelation,
  portCorrelation as _portCorrelation,
  fuzzerPayloads as _fuzzerPayloads,
  intelSummary as _intelSummary,
  payloadLookup as _payloadLookup,
  readPayload as _readPayload,
  listPayloadCategories as _listPayloadCategories,
  templateLookup as _templateLookup,
  listAttackVectors as _listAttackVectors,
  attackVectors as _attackVectors,
  attackPlan as _attackPlan,
  bypassLookup as _bypassLookup,
  chainLinks as _chainLinks,
  retryGuidance as _retryGuidance,
  orchestration as _orchestration,
  modelFallback as _modelFallback,
  doctrineMap as _doctrineMap,
  wstgMap as _wstgMap,
  techniqueLookup as _techniqueLookup,
  frameworkTricks as _frameworkTricks,
  resourceLookup as _resourceLookup,
  taxonomy as _taxonomy,
  abSignal as _abSignal,
  listAbSignalClasses as _listAbSignalClasses,
  cveChain as _cveChain,
  listCveChains as _listCveChains,
  appPlaybook as _appPlaybook,
  listAppPlaybooks as _listAppPlaybooks,
  domainPlaybook as _domainPlaybook,
  listDomainPlaybooks as _listDomainPlaybooks,
} from "./intel.js";
import { activeScan } from "./active.js";
import { startEngagement as _startEngagement, setPhase as _setPhase, trackHypothesis as _trackHypothesis, engagementStatus as _engagementStatus } from "./engagement.js";
import { startCampaign as _startCampaign, finalizeCampaign as _finalizeCampaign, noteAgent as _noteAgent, noteAsset as _noteAsset, setLaunchRestrictions as _setLaunchRestrictions, getCoverageSignals as _getCoverageSignals, coverageFloorCheck as _coverageFloorCheck, verifyCoverageDigest as _verifyCoverageDigest, resetCoverage as _resetCoverage } from "./coverage-signals.js";
import { instrumentServer } from "./tool-runtime.js";
import { toolSearch as _toolSearch, toolHelp as _toolHelp } from "./tool-catalog.js";
import { budgetStatus as _budgetStatus, setBudget as _setBudget, resetBudget as _resetBudget } from "./budget.js";
import { journalStatus as _journalStatus, journalList as _journalList, journalClear as _journalClear, journalReset as _journalReset } from "./action-journal.js";
import { auditVerify as _auditVerify } from "./audit.js";
import { findPersonalData as _findPersonalData } from "./piiscan.js";
import { findSecrets as _findSecrets } from "./secretscan.js";
import { refuteCheck as _refuteCheck } from "./refute.js";
import { replayVerify as _replayVerify } from "./replay.js";
import { mcpAudit as _mcpAudit, mcpAuditFindings as _mcpAuditFindings } from "./mcp-audit.js";
import { exposureScore as _exposureScore } from "./exposure-score.js";
import { attackPathReport as _attackPathReport } from "./attack-path.js";
import { frameworkAssessment as _frameworkAssessment } from "./framework-assessment.js";
import { retestVerdicts as _retestVerdicts } from "./retest.js";
import { analyzeChangedFiles as _analyzeChangedFiles } from "./incremental.js";
import { makeFinding, transition as _transition, canTransition as _canTransition, LIFECYCLE_TRANSITIONS as _LIFECYCLE, computeConfidence as _computeConfidence, confidenceLevel as _confidenceLevel, setConfidenceWeights as _setConfidenceWeights, getConfidenceWeights as _getConfidenceWeights, attachEvidence as _attachEvidence, retestFinding as _retestFinding, type FindingStatus, type FindingTarget, type Severity, type Finding } from "./finding.js";
import { makeEvidence as _makeEvidence, redactSecrets as _redactSecrets, evidenceRoles as _evidenceRoles, type EvidenceType, type EvidenceRole } from "./evidence.js";
import { verifyEvidenceGrounding as _verifyEvidenceGrounding } from "./evidence-grounding.js";
import { compilePlan as _compilePlan } from "./plan-compiler.js";
import { recordExchange as _recordExchange, listExchanges as _listExchanges, getExchange as _getExchange, clearTraffic as _clearTraffic, trafficStats as _trafficStats, groundTrafficEvidence as _groundTrafficEvidence, installTrafficRecorder as _installTrafficRecorder, uninstallTrafficRecorder as _uninstallTrafficRecorder, isTrafficRecorderInstalled as _isTrafficRecorderInstalled } from "./traffic.js";
import { traceDataFlow, groupVariants } from "./dataflow.js";
import { analyzeTaint, taintTree } from "./taint.js";
import { analyzeDataFlow2 } from "./eagle2.js";
import { analyzeDifferential, analyzeDifferentialFiles, analyzeGitDiff, analyzePatch, analyzePatchFiles } from "./differential.js";
import { listFrameworks, detectFramework, frameworkProfile, scanFramework } from "./frameworks.js";
import { browserValidate, type BrowserCheck } from "./browser.js";
import { browserAgent, detectAuthForm, browserDiagnostics, browserClose, type BrowserOp } from "./browser-agent.js";
import { driveChromeDevtools } from "./devtools.js";
import { checkMcpServers } from "./mcp-status.js";
import { analyzeTaintUniversal, detectLanguage, listLanguages } from "./universal-taint.js";
import { detectRouteConfusion } from "./route-confusion.js";
import { detectComplexBugs } from "./complex-bugs.js";
import "./adapters.js"; // register language adapters at import time
import { nextSteps } from "./guidance.js";
import { scanSinks, detectSourceLeak } from "./sinks.js";
import { patternLookup, listPatterns, submissionGate } from "./patterns.js";
import { mitreLookup, listMitreMap } from "./mitre.js";
import { blindSqli, listBlindSqliDbms, WAF_BYPASS } from "./blind-sqli.js";
import { wafBypass, listWafBypassDbms } from "./waf-bypass.js";
import { synonymsFor, listAliases } from "./synonyms.js";
import { scanGitHistory } from "./git-history.js";
import { validateLeakedKey } from "./key-validation.js";
import { hackbotArenaList, hackbotArenaBrief, hackbotArenaCoverage } from "./hackbot-arena.js";
import { severityCalibrate, listSeverityMap } from "./severity.js";
import { scaffoldEngagement } from "./engagement.js";
import { dataRefresh } from "./datarefresh.js";
import { runVerificationHarness } from "./verify-harness.js";
import { scanVariants } from "./variants.js";
import { crackHash } from "./hash.js";
import { liveRecon } from "./live-recon.js";
import { brokenLinkScan } from "./broken-link.js";
import { surfaceMap } from "./surface-map.js";
import { invalidateCorpusCache, loadCorpusEntries, corpusSourceIsLive } from "./nuclei-corpus.js";
import { cveVerify } from "./cve-verify.js";
import { jwtForge } from "./jwt-forge.js";
import { protoPollutionProbe } from "./proto-pollution.js";
import { smugglingTest } from "./smuggling.js";
import { nucleiScan } from "./nuclei-scan.js";
import { paramSurface } from "./param-surface.js";
import { targetHealth, circuitStatus } from "./circuit-breaker.js";
import { totp, hotpToken } from "./totp.js";
import { wetDryTrace } from "./wet-dry.js";
import { assetDiscovery } from "./asset-discovery.js";
import { screenshot } from "./screenshot.js";
import { authLogin } from "./auth-session.js";
import { strikeVerify, verifyFileRead, resolveFinding as _resolveFinding, type StrikeVerdict } from "./strike.js";
import { cvssAssess, type CvssInput } from "./cvss.js";
import { dedupFindings, uniqueFindings } from "./dedup.js";
import { reportMarkdown, reportJson, saveReport, perFindingReports } from "./report.js";
import { runBenchmark, captureFalsePositive } from "./benchmark.js";
import { recordVerdict, sinkToVector, hitRates, topVectors, queryIntel, recall } from "./intelligence.js";
import { complianceMap, complianceSummary } from "./compliance.js";
import { createObligation, nextObligation as _nextObligation, dischargeObligation as _dischargeObligation, listObligations as _listObligations, openCount as _openCount } from "./obligations.js";
import { completeCheckpointsFor as _completeCheckpointsFor, listCheckpoints as _listCheckpoints } from "./checkpoint.js";
import { analyzeSecurityState } from "./security-state.js";
import { frameworkKnowledge, listFrameworks as listSecurityFrameworks } from "./framework-security.js";
import { variantScan } from "./variant-scan.js";
import { actionSurface } from "./action-heuristics.js";
import { cacheGapScan } from "./cache-gap.js";
import { blindOracle, confirmBlindSqli, blindSqliExtract } from "./blind-oracle.js";
import { paramPrecedenceScan } from "./param-precedence.js";
import { raceTest } from "./race-test.js";
import { analyzeJwt } from "./jwt-analyze.js";
import { oobStart, oobPoll, oobStop, oobList } from "./oob.js";
import { web3Audit, web3Rank, foundryPoc } from "./web3.js";
import { killList, huntingDoctrine, exhaustionChecklist, sqliTypes, sqliDiagnosis } from "./doctrine.js";
import { setConstraint as _setConstraint, setDefaultMode as _setDefaultMode, listConstraints as _listConstraints, clearConstraint as _clearConstraint, checkConstraint as _checkConstraint, renderConstraints as _renderConstraints } from "./constraints.js";
import { setGoals as _setGoals, proveGoal as _proveGoal, goalStatus as _goalStatus, decomposeGoal as _decomposeGoal, goalTree as _goalTree } from "./goals.js";
import { recordFact as _recordFact, listFacts as _listFacts, lineage as _lineage } from "./facts.js";
import { surfaceAdd as _surfaceAdd, surfaceVerdict as _surfaceVerdict, coverageSummary as _coverageSummary } from "./surface-coverage.js";
import { mmh3 as _mmh3, faviconHash as _faviconHash, fingerprintBundle as _fingerprintBundle, decodeFavicon as _decodeFavicon } from "./fingerprint.js";
import { siblingScan } from "./sibling-scan.js";
import { autoPoc, listPocTypes } from "./auto-poc.js";
import { foundryRun } from "./foundry-run.js";
import { resolveCheck, watchlist } from "./hunting-intel.js";
import { runEnterpriseBenchmark } from "./enterprise-benchmark.js";
import { coverageMatrix } from "./coverage.js";
import { checkLatestVersion } from "./update.js";
import { VERSION } from "./version.js";
import { INSTRUCTIONS } from "./instructions.js";

export function createServer(): McpServer {
  const server = new McpServer(
    {
      name: "blitzstrike",
      version: VERSION,
    },
    {
      instructions: INSTRUCTIONS,
    },
  );

  // Server-side runtime: every tool call is counted on the active campaign,
  // budgeted, journal-gated (actionful tools) and catalogued for tool_search.
  instrumentServer(server);

  // ---- BLITZ ----
  server.registerTool(
    "blitz_scan",
    {
      title: "BLITZ scan",
      description:
        "BLITZ: scan a source tree for unauth entry points + dangerous sinks with file:line refs.",
      inputSchema: {
        path: z.string().describe("Directory to scan"),
        max_files: z.number().int().optional().describe("Max files (default 5000)"),
      },
    },
    async ({ path, max_files }) => {
      const files = iterSourceFiles(path, max_files ?? 5000);
      const results = files.map((f) => scanFile(f));
      const endpoints = results.flatMap((r) =>
        r.endpoints.map((e) => ({ file: r.file, line: e.line, hook: e.hook })),
      );
      const sinks = results.flatMap((r) =>
        r.sinks.map((s) => ({ file: r.file, line: s.line, sink: s.sink, class: s.class })),
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              root: path,
              files_scanned: files.length,
              endpoints,
              sinks,
            }),
          },
        ],
      };
    },
  );

  server.registerTool(
    "blitz_file",
    {
      title: "BLITZ single-file scan",
      description: "BLITZ: scan a single source file for entry points + sinks.",
      inputSchema: {
        path: z.string().describe("File to scan"),
      },
    },
    async ({ path }) => {
      const r = scanFile(path);
      return {
        content: [{ type: "text", text: JSON.stringify(r) }],
      };
    },
  );

  server.registerTool(
    "review_harness",
    {
      title: "Per-file review harness (full-coverage, deterministic rubric)",
      description:
        "The 'harness beats model' discipline: apply a FIXED 5-signal rubric (entry_points / auth_gates / sinks / secrets / logic_bugs) to EVERY enumerated source file and emit a structured per-file verdict + a full-coverage report (files reviewed, clean vs with-findings, per-class signal frequency). Guarantees no file is skipped and every file is reviewed the same way — a COMPLETE map of the codebase, not a partial scan. Sort most signal-dense files first. Use this first on any source repo to establish full coverage before chasing individual detectors.",
      inputSchema: {
        path: z.string().describe("Directory to review (every source file under it)"),
        max_files: z.number().int().optional().describe("Max files (default 5000)"),
      },
    },
    async ({ path, max_files }) => {
      return { content: [{ type: "text", text: JSON.stringify(reviewHarness(path, max_files ?? 5000)) }] };
    },
  );

  // ---- EAGLE-EYE ----
  server.registerTool(
    "eagle_eye",
    {
      title: "EAGLE-EYE trace",
      description:
        "EAGLE-EYE: return a function's full body, sinks in scope, and auth gates in scope.",
      inputSchema: {
        path: z.string().describe("File path"),
        symbol: z.string().describe("Function/method name to locate"),
      },
    },
    async ({ path, symbol }) => {
      const r = traceFunction(path, symbol);
      return {
        content: [{ type: "text", text: JSON.stringify(r) }],
      };
    },
  );

  server.registerTool(
    "eagle_grep",
    {
      title: "EAGLE-EYE precision grep",
      description:
        "EAGLE-EYE: report a sink ONLY inside a function body, flagged guarded/un-guarded (anti-grep-monkey).",
      inputSchema: {
        path: z.string().describe("Directory to search"),
        sink: z.string().describe("Sink token to find (e.g. 'move_uploaded_file(')"),
        max_hits: z.number().int().optional().describe("Max hits (default 50)"),
      },
    },
    async ({ path, sink, max_hits }) => {
      const hits = grepInFunctions(path, sink, max_hits ?? 50);
      return {
        content: [{ type: "text", text: JSON.stringify(hits) }],
      };
    },
  );

  server.registerTool(
    "enrich_scan",
    {
      title: "BLITZ+EAGLE-EYE chain enrichment",
      description:
        "Scan a source tree AND match detected sinks to escalation chains (chains.json).",
      inputSchema: {
        path: z.string().describe("Directory to scan"),
        max_files: z.number().int().optional().describe("Max files (default 2000)"),
      },
    },
    async ({ path, max_files }) => {
      const r = enrichScan(path, max_files ?? 2000);
      return {
        content: [{ type: "text", text: JSON.stringify(r) }],
      };
    },
  );

  // ---- STRIKE ----
  server.registerTool(
    "strike_verify",
    {
      title: "STRIKE live verification",
      description:
        "STRIKE: live HTTP verification with marker + negative control + baseline. Marker matching tolerates case, separator and invisible-character rewrites (NFKC), so a WAF-transformed reflection still counts. Verdict: confirmed (marker reflected, control NOT) / false_positive (both reflected) / unconfirmed (marker not reflected) / blocked. Returns redacted SHA-256-tagged evidence; response_leaks lists checksum-valid PII and credential-like values found in the responses (masked). " +
        "USE WHEN: you have a hypothesis and need to prove (or refute) it live. " +
        "NEXT: feed the verdict to strike_resolve to advance the finding's lifecycle.",
      inputSchema: {
        url: z.string().describe("Target URL"),
        method: z.enum(["GET", "POST"]).optional().describe("HTTP method"),
        data: z.string().optional().describe("POST body template; a literal {{MARKER}} is replaced"),
        headers: z.string().optional().describe("JSON object of extra headers"),
        marker: z.string().optional().describe("Unique string the payload should reflect (defaults to a random token)"),
        control: z.string().optional().describe("Benign lookalike for the negative control (defaults to a random token)"),
        param: z.string().optional().describe("Query/body param name to inject into (default 'q')"),
        timeout: z.number().int().optional().describe("Timeout seconds (default 15)"),
      },
    },
    async ({ url, method, data, headers, marker, control, param, timeout }) => {
      let hdrs: Record<string, string> = {};
      try { hdrs = headers ? JSON.parse(headers) : {}; } catch { /* ignore */ }
      const verdict = await strikeVerify({
        url,
        method: method ?? "GET",
        data,
        headers: hdrs,
        marker,
        control,
        param,
        timeout: timeout ? timeout * 1000 : undefined,
      });
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ...verdict,
            next_steps: [
              `Verdict: ${verdict.status} — ${verdict.reason}`,
              verdict.status === "confirmed"
                ? "Confirmed. Attach to the finding with strike_resolve, then record evidence (finding_create already carried SHA-256 artifacts)."
                : verdict.status === "false_positive"
                  ? "False positive. Reject the finding via strike_resolve to close it out."
                  : "Not confirmed. Refine the payload or trace reachability (taint_file / eagle_eye) before re-validating.",
            ],
          }),
        }],
      };
    },
  );

  server.registerTool(
    "verify_file_read",
    {
      title: "Verify arbitrary file read / path traversal (marker file vs negative control)",
      description:
        "STRIKE: deterministic verification of an arbitrary-file-read / path-traversal hypothesis (CWE-22). Reads a marker file (/etc/passwd) vs a non-existent negative-control path and compares: confirmed (marker returns file content, control does not) / unconfirmed (indistinguishable or gated by auth) / blocked (unreachable). Supports raw POST body (bodyRaw=true) or a named query/body param. Never leaves a bare hypothesis — always returns a verdict + reason.",
      inputSchema: {
        url: z.string().describe("Target URL (e.g. the file-read endpoint)"),
        method: z.enum(["GET", "POST"]).optional().describe("HTTP method (default POST)"),
        param: z.string().optional().describe("Query/body param name that carries the path (default 'path')"),
        bodyRaw: z.boolean().optional().describe("Treat the raw POST body as the filesystem path (default false)"),
        headers: z.string().optional().describe("JSON object of extra headers"),
        markerPath: z.string().optional().describe("Marker file to read (default /etc/passwd)"),
        timeout: z.number().int().optional().describe("Timeout seconds (default 15)"),
      },
    },
    async ({ url, method, param, bodyRaw, headers, markerPath, timeout }) => {
      let hdrs: Record<string, string> = {};
      try { hdrs = headers ? JSON.parse(headers) : {}; } catch { /* ignore */ }
      const verdict = await verifyFileRead({
        url,
        method: method ?? "POST",
        param,
        bodyRaw: bodyRaw ?? false,
        headers: hdrs,
        markerPath,
        timeoutMs: timeout ? timeout * 1000 : undefined,
      });
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ...verdict,
            next_steps: [
              `Verdict: ${verdict.status} — ${verdict.reason}`,
              verdict.status === "confirmed"
                ? "Confirmed arbitrary file read. Record with finding_create + attach the marker/control evidence."
                : verdict.status === "blocked"
                  ? "Blocked. Target unreachable — retry or re-check scope."
                  : "Unconfirmed. The response is gated (auth/session) or the file is not read — obtain a low-priv session and re-run with a valid session, or mark the finding unconfirmed with this evidence.",
            ],
          }),
        }],
      };
    },
  );

  server.registerTool(
    "replay_verify",
    {
      title: "Replay verification (k-of-n) — re-run the STRIKE check with a fresh marker",
      description:
        "STRIKE+REPLAY: confirm a live finding by REPRODUCING it — runs strike_verify n times (default 3), each with a NEW random marker, and requires k confirmations (default 2). Attempts that cannot complete (target blocked/refused) do not count toward k. Status: verified (>= k confirmed) / unstable (k can no longer be reached) / candidate (verification could not complete — human review). Use when a single strike_verify confirmation needs to survive 'can you reproduce it?' before it ships.",
      inputSchema: {
        url: z.string().describe("Target URL"),
        method: z.enum(["GET", "POST"]).optional().describe("HTTP method"),
        data: z.string().optional().describe("POST body template; {{MARKER}} is replaced with each attempt's fresh marker"),
        headers: z.string().optional().describe("JSON object of extra headers"),
        param: z.string().optional().describe("Query/body param name to inject into (default 'q')"),
        timeout: z.number().int().optional().describe("Per-attempt timeout seconds (default 15)"),
        n: z.number().int().min(1).max(10).optional().describe("Attempts (default 3)"),
        k: z.number().int().min(1).max(10).optional().describe("Required confirmed attempts (default 2, <= n)"),
      },
    },
    async ({ url, method, data, headers, param, timeout, n, k }) => {
      let hdrs: Record<string, string> = {};
      try { hdrs = headers ? JSON.parse(headers) : {}; } catch { /* ignore */ }
      const out = await _replayVerify({
        url,
        method: method ?? "GET",
        data,
        headers: hdrs,
        param,
        timeout: timeout ? timeout * 1000 : undefined,
        n,
        k,
      });
      return { content: [{ type: "text", text: JSON.stringify(out) }] };
    },
  );

  server.registerTool(
    "response_scan",
    {
      title: "Scan a response for PII and credential-like values",
      description:
        "LEAK-SCAN: deterministically scan any response text (from curl, a browser, an API reply, an error page) for personal data and credentials WITHOUT needing a planted marker. Personal data is validated by its own checksum (IBAN mod-97 + country length, payment card Luhn + network prefix, Turkish TC identity number) and credential-like values by high-precision formats (AWS/GitHub/Slack/OpenAI/Stripe keys, private key block, JWT, connection string with password, password= assignment). Published test values and anything already present in `sent` are ignored. Values are masked in the result.",
      inputSchema: {
        text: z.string().describe("Response text to scan"),
        sent: z.string().optional().describe("What was sent to the target (echoes are excluded)"),
      },
    },
    async ({ text, sent }) => {
      const pii = _findPersonalData(text, sent ?? "");
      const secrets = _findSecrets(text, sent ?? "");
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            pii,
            secrets,
            total: pii.length + secrets.length,
            hint: pii.length + secrets.length
              ? "Regex-validated values found (checksums verified) — treat as a data-exposure lead and verify the response is from the in-scope target before reporting."
              : "No checksum-valid PII or high-precision credential pattern found.",
          }),
        }],
      };
    },
  );

  server.registerTool(
    "strike_resolve",
    {
      title: "Resolve a finding from a STRIKE verdict",
      description:
        "STRIKE+FINDINGS: take a canonical Finding and a STRIKE verdict, and advance the lifecycle end-to-end — hypothesis->validating->confirmed (marker reflected, control inert) or ->false_positive/blocked/unconfirmed. Returns the updated finding with evidence + recomputed confidence.",
      inputSchema: {
        finding: z.string().describe("JSON of the canonical Finding object (from finding_create)"),
        verdict: z.string().describe("JSON of the STRIKE verdict (from strike_verify)"),
      },
    },
    async ({ finding, verdict }) => {
      let f: Finding;
      let v: StrikeVerdict;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON" }) }] }; }
      try { v = JSON.parse(verdict); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid verdict JSON" }) }] }; }
      const updated = _resolveFinding(f, v);
      // EMPIRICAL PRIOR: record the verified verdict into the intelligence ledger
      // so hit-rates feed back into attack_plan's success_probability (Bayesian).
      const outcome = v.status === "confirmed" ? "confirmed" : v.status === "false_positive" ? "false_positive" : null;
      if (outcome) {
        recordVerdict({
          vector: sinkToVector(f.sink?.type ?? ""),
          outcome,
          severity: f.classification?.severity,
          target: f.target?.host ?? f.target?.endpoint,
          cvss: f.classification?.cvss_score,
        });
      }
      // Discharge the finding's proof obligation when the verdict settles it.
      const fst = (updated as { status?: string }).status;
      const oblStatus = fst === "confirmed" ? "verified" : fst === "false_positive" ? "refuted" : fst === "blocked" ? "blocked" : null;
      if (oblStatus) _dischargeObligation({ correlation_id: `finding:${f.id}`, status: oblStatus, note: `strike_resolve: ${fst}` });
      return { content: [{ type: "text", text: JSON.stringify(updated) }] };
    },
  );

  server.registerTool(
    "scan_leaked_source",
    {
      title: "Scan leaked source/error text for sinks",
      description:
        "EAGLE-EYE: scan ARBITRARY leaked text (a 500 traceback, a debug page, a source dump, a config file, an error message, a credential dump) for dangerous sinks — eval/exec/os.system (RCE), render_template_string (SSTI), SQL string-building, requests.get (SSRF), file read (LFI), SECRET_KEY/API keys, hardcoded creds, pickle/unserialize, XML parse (XXE). Each hit returns the line, the snippet, and the next action. Use this the moment any response leaks code or config, so no sink is missed by eyeballing. Pass `text` directly, or `url` to fetch + scan a response.",
      inputSchema: {
        text: z.string().optional().describe("The leaked text to scan (source, traceback, config, error)"),
        url: z.string().optional().describe("A URL whose response should be fetched and scanned for source leaks + sinks"),
      },
    },
    async ({ text, url }) => {
      let body = text ?? "";
      if (url && !body) {
        try {
          const r = await safeFetch(url, { redirect: "follow", headers: researchHeaders() });
          body = await r.text();
        } catch {
          return { content: [{ type: "text", text: JSON.stringify({ error: "fetch failed", url }) }] };
        }
      }
      const leak = detectSourceLeak(body);
      const sinks = scanSinks(body);
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            source_leak_detected: leak,
            sinks_found: sinks.length,
            sinks,
            hint: leak
              ? "This response leaks source/traceback. Enumerate each sink above and exploit it (RCE/secret first) — do not just note the leak."
              : "No classic traceback/debug signature detected; sinks below (if any) still apply to whatever text was scanned.",
          }),
        }],
      };
    },
  );

  server.registerTool(
    "crack_hash",
    {
      title: "Identify + crack a dumped credential hash",
      description:
        "CREDENTIAL: when you dump password hashes, EXECUTE this instead of leaving 'crack the hashes' as a recommendation. Identifies the hash type (bcrypt/md5/sha1/sha256/sha512/ntlm) and immediately tries a built-in common-password list offline, then streams any supplied wordlist (and autoloads seclists/rockyou when present), then returns the exact hashcat/john command for the full crack. Pass one hash string or a list.",
      inputSchema: {
        hash: z.string().describe("The hash string (or a list of hashes, one per line)"),
        extra: z.array(z.string()).optional().describe("Extra candidate passwords to try (e.g. usernames, target-specific words)"),
        wordlist: z.string().optional().describe("Optional wordlist file path(s) to stream (comma-separated). Autoloads rockyou/seclists if present."),
        maxCandidates: z.number().int().optional().describe("Max wordlist candidates to stream (default 5,000,000)"),
      },
    },
    async ({ hash, extra, wordlist, maxCandidates }) => {
      const hashes = hash.split(/\r?\n/).map((h) => h.trim()).filter(Boolean).slice(0, 50);
      const wl = wordlist ? wordlist.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
      const results = [];
      for (const h of hashes) {
        results.push({ hash: h.slice(0, 24) + (h.length > 24 ? "…" : ""), ...(await crackHash(h, extra ?? [], { wordlist: wl, maxCandidates })) });
      }
      return { content: [{ type: "text", text: JSON.stringify({ hashes_scanned: results.length, results }) }] };
    },
  );

  server.registerTool(
    "scope_check",
    {
      title: "STRIKE scope classification",
      description:
        "STRIKE: classify a target against scope (intel for the report — not a gate). Exclusion-aware, mode-aware.",
      inputSchema: {
        target: z.string().describe("Target URL/host"),
        scope: z.string().optional().describe("In-scope patterns; '-' prefix = exclusion"),
        mode: z.string().optional().describe("Engagement mode (bug-bounty/ctf/offensive/...)"),
      },
    },
    async ({ target, scope, mode }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(scopeCheck(target, scope ?? "", mode ?? "bug-bounty")) }],
      };
    },
  );

  server.registerTool(
    "active_scan",
    {
      title: "STRIKE live black-box scan",
      description:
        "STRIKE: live black-box scan of a URL — fingerprint, WAF detection, tech correlation, endpoint discovery. No authorization gate (the repo disclaimer covers responsibility).",
      inputSchema: {
        target: z.string().describe("Target URL/host to scan"),
        scope: z.string().optional().describe("In-scope patterns (required for strict modes)"),
        mode: z.string().optional().describe("Engagement mode (bug-bounty/ctf/offensive/...)"),
      },
    },
    async ({ target, scope, mode }) => {
      const gate = scopeCheck(target, scope ?? "", mode ?? "bug-bounty");
      // No authorization gate — the repo disclaimer places responsibility on the user.
      const allowed = true;
      const result = await activeScan(target, scope ?? "", mode ?? "bug-bounty", allowed);
      return {
        content: [{ type: "text", text: JSON.stringify({ scope_gate: gate, ...result }) }],
      };
    },
  );

  server.registerTool(
    "live_recon",
    {
      title: "Full live reconnaissance (multi-phase)",
      description:
        "STRIKE: comprehensive live recon — fingerprint, WAF, tech+version detection, crawler (links/scripts/robots/sitemap), parameter discovery, subdomain enumeration (crt.sh), API endpoint discovery, and intel correlation (tech/CVE/port/payloads/templates). " +
        "Returns next_steps so you know exactly what to do after each result. " +
        "USE WHEN: you have a live URL and need to map its full attack surface before source analysis or exploitation.",
      inputSchema: {
        target: z.string().describe("Target URL/host"),
      },
    },
    async ({ target }) => {
      const result = await liveRecon(target, true);
      return {
        content: [{ type: "text", text: JSON.stringify(result) }],
      };
    },
  );

  server.registerTool(
    "run_engagement",
    {
      title: "STRIKE full engagement",
      description:
        "STRIKE: the DEFAULT first call when the user asks to test / scan / audit / engagement / pentest a URL or source path. Runs the whole audit in ONE call (no babysitting): source path -> triage -> chain enrichment -> findings -> inline report (markdown+JSON+SARIF); URL -> full autonomous live pipeline (live_recon + reflected/headers/redirect/traversal/CORS + SSTI/SSRF/SQLi/command-injection/XSS) -> findings -> report.",
      inputSchema: {
        target: z.string().describe("Source path or URL"),
        scope: z.string().optional().describe("Scope (for URL targets)"),
        mode: z.string().optional().describe("Engagement mode"),
        max_files: z.number().int().optional().describe("Max files (default 2000)"),
        remember: z.boolean().optional().describe("Auto-capture matched chains to memory (default true)"),
        resume: z.boolean().optional().describe("Resume this target from its checkpoint when one is fresh (default true) — reuses recon/sweep instead of re-running; pass false for a fresh run"),
      },
    },
    async ({ target, scope, mode, max_files, remember, resume }) => {
      // Auto-classify: source path on disk -> static pipeline; live host ->
      // autonomous marker sweep. Scheme-less domains/IPs get https:// prepended.
      const cls = classifyTarget(target);
      const r = cls.kind === "live"
        ? await runLiveEngagement(cls.target, scope ?? "", mode ?? "bug-bounty", { resume: resume ?? true })
        : runEngagement(cls.target, scope ?? "", mode ?? "bug-bounty", max_files ?? 2000, remember ?? true);
      // Surface the "orchestrator in control" banner as a standalone text block
      // (first), so it visibly appears in the client terminal rather than being
      // buried inside the JSON result.
      const banner = typeof r.banner === "string" ? r.banner : "";
      const planText = Array.isArray(r.plan) && r.plan.length ? `\n\nplan:\n${formatPlanChecklist(r.plan)}` : "";
      const resumedInfo = r.resumed as { from_checkpoint?: boolean; phase?: string | null } | undefined;
      const resumedTag = resumedInfo?.from_checkpoint ? `, resumed_from=${resumedInfo.phase ?? "checkpoint"}` : "";
      const statusLine =
        r.status === "BLOCKED"
          ? `✋ BLOCKED — ${r.reason ?? "scope required"}`
          : `→ ${Array.isArray(r.findings) ? r.findings.length : 0} finding(s), status=${r.status ?? "COMPLETE"}${resumedTag}`;
      return {
        content: [
          { type: "text", text: banner ? `${banner}${planText}\n\n${statusLine}` : statusLine },
          { type: "text", text: JSON.stringify(r) },
        ],
      };
    },
  );

  server.registerTool(
    "run_autonomous",
    {
      title: "STRIKE autonomous engagement (surface + escalation)",
      description:
        "ORCHESTRATION: like run_engagement but the escalation path is pre-attached to every finding (chain name/severity/prerequisites + ordered next_steps with action + tool_hint + success_criteria + negative_control). Use when the user asks to test / scan / audit a target and you want the 'what to do next' already computed per finding.",
      inputSchema: {
        target: z.string().describe("Source path or URL"),
        scope: z.string().optional().describe("Scope (for URL targets)"),
        mode: z.string().optional().describe("Engagement mode"),
        max_passes: z.number().int().min(1).max(5).optional().describe("Max deepen passes (default 3)"),
        resume: z.boolean().optional().describe("Resume this target from its checkpoint when one is fresh (default true) — pass false for a fresh run"),
      },
    },
    async ({ target, scope, mode, max_passes, resume }) => {
      const r = await runAutonomous(target, scope ?? "", mode ?? "bug-bounty", max_passes ?? 3, { resume: resume ?? true });
      const banner = typeof r.banner === "string" ? r.banner : "";
      const leads = Array.isArray(r.verification_targets) ? r.verification_targets.length : 0;
      const aResumed = r.resumed as { from_checkpoint?: boolean; phase?: string | null } | undefined;
      const statusLine =
        `→ ${Array.isArray(r.findings) ? r.findings.length : 0} finding(s), ${leads} CVE lead(s) to verify, ` +
        `status=${String(r.status ?? "detected")}, termination=${String(r.termination ?? "awaiting_verification")}` +
        (aResumed?.from_checkpoint ? `, resumed_from=${aResumed.phase ?? "checkpoint"}` : "") +
        (leads > 0 ? `\nNOT complete — run cve_verify on each verification_targets entry (a version match is a hypothesis, never a finding), then verify findings and generate_report.` : "");
      return {
        content: [
          { type: "text", text: banner ? `${banner}\n\n${statusLine}` : statusLine },
          { type: "text", text: JSON.stringify(r) },
        ],
      };
    },
  );

  server.registerTool(
    "blitz_status",
    {
      title: "Engagement progress banner",
      description:
        "Format a terminal-friendly live progress snapshot of the running engagement — current stage (of the scope→recon→analyze→verify→review→report pipeline), finding counts, and task status. Call it to announce progress to the user as you drive the audit.",
      inputSchema: {
        phase: z.string().optional().describe("Current stage: scope/recon/analyze/verify/review/report"),
        findings: z.record(z.string(), z.number()).optional().describe("Finding counts, e.g. {detected:4,hypothesis:2,confirmed:1,false_positive:0}"),
        tasks: z.array(z.object({ id: z.string(), objective: z.string(), status: z.string() })).optional().describe("Task list with status"),
      },
    },
    async ({ phase, findings, tasks }) => {
      return {
        content: [{ type: "text", text: formatStatus({ phase, findings, tasks }) }],
      };
    },
  );

  server.registerTool(
    "list_chains",
    {
      title: "STRIKE list chains",
      description: "STRIKE: list all escalation chains in the data layer (chains.json).",
      inputSchema: {},
    },
    async () => {
      return {
        content: [{ type: "text", text: JSON.stringify(listChains()) }],
      };
    },
  );

  server.registerTool(
    "pattern_lookup",
    {
      title: "Empirical pattern lookup",
      description:
        "GROUNDING: return the empirical grounding for a detector type / vuln class — its CWE, its real-world signature, the escalation chains it composes into (cross-ref chains.json), citable references, and its typical bug-bounty payout range (typical_payout / payout_min / payout_max) for impact-first prioritization. Use to turn a raw detector hit into a grounded, class-aware finding. Pass 'list' to enumerate all grounded classes.",
      inputSchema: {
        id: z.string().describe("Detector/vuln class id (sql_injection, ssrf, idor-like missing_authz, …), or 'list'"),
      },
    },
    async ({ id }) => {
      if (id === "list") return { content: [{ type: "text", text: JSON.stringify(listPatterns()) }] };
      const p = patternLookup(id);
      if (!p) return { content: [{ type: "text", text: JSON.stringify({ error: `no pattern for '${id}'`, known: listPatterns().map((x) => x.id) }) }] };
      return { content: [{ type: "text", text: JSON.stringify(p) }] };
    },
  );

  server.registerTool(
    "mitre_lookup",
    {
      title: "MITRE ATT&CK mapping",
      description:
        "INTEL: map a detector class to the MITRE ATT&CK Enterprise technique(s) a real adversary uses to achieve that outcome (e.g. sql_injection → T1190 Exploit Public-Facing Application, hardcoded_secret → T1552 Unsecured Credentials). Returns technique id + name + tactic, or 'list' for the full class→ATT&CK table. Include the ATT&CK technique in every finding/report.",
      inputSchema: {
        type: z.string().describe("Detector/vuln class id, or 'list'"),
      },
    },
    async ({ type }) => {
      if (type === "list") return { content: [{ type: "text", text: JSON.stringify(listMitreMap()) }] };
      const m = mitreLookup(type);
      return { content: [{ type: "text", text: JSON.stringify(m.length ? m : { error: `no ATT&CK mapping for '${type}'`, known: listMitreMap().map((x) => x.type) }) }] };
    },
  );

  server.registerTool(
    "blind_sqli",
    {
      title: "Blind SQLi metadata engine (playbook)",
      description:
        "BLIND SQLi: return the deterministic metadata-extraction playbook for a DBMS (mysql | postgresql | mssql | oracle | sqlite) — oracle-confirmation probes (boolean TRUE/FALSE + time), the character-extraction template (SUBSTRING/SUBSTR + binary-search method), and the metadata targets in order (version → database → user → system vars → tables → columns → data), plus the WAF/IPS bypass map. Pair with blind_oracle (detect the sink) and oob_start (confirm a blind hit). Use when a param reaches SQL but returns no error/result.",
      inputSchema: {
        dbms: z.string().describe("Target DBMS: mysql | postgresql | mssql | oracle | sqlite (or 'list')"),
      },
    },
    async ({ dbms }) => {
      if (dbms === "list") return { content: [{ type: "text", text: JSON.stringify({ dbms: listBlindSqliDbms(), waf_bypass: WAF_BYPASS }) }] };
      const p = blindSqli(dbms);
      if (!p) return { content: [{ type: "text", text: JSON.stringify({ error: `no blind-SQLi playbook for '${dbms}'`, known: listBlindSqliDbms(), waf_bypass: WAF_BYPASS }) }] };
      return { content: [{ type: "text", text: JSON.stringify({ ...p, waf_bypass: WAF_BYPASS }) }] };
    },
  );

  server.registerTool(
    "waf_bypass",
    {
      title: "WAF/IPS bypass map (comprehensive)",
      description:
        "BYPASS: return the comprehensive WAF/IPS bypass map for a DBMS — 10 generic categories (comment-space, func-paren-split, keyword-split, whitespace-alt, case-obfuscation, encoding, string-obfuscation, operator-alt, keyword-alt, http-level) + the DBMS-specific techniques (mysql | postgresql | mssql | oracle | sqlite). Use when a payload is being filtered/blocked and you need an evasion variant.",
      inputSchema: {
        dbms: z.string().optional().describe("Target DBMS for specific techniques, or 'generic' (or omit) for the generic map; 'list' for available DBMS"),
      },
    },
    async ({ dbms }) => {
      if (dbms === "list") return { content: [{ type: "text", text: JSON.stringify({ dbms: listWafBypassDbms() }) }] };
      const w = wafBypass(dbms ?? "generic");
      return { content: [{ type: "text", text: JSON.stringify(w) }] };
    },
  );

  server.registerTool(
    "exhaustion_checklist",
    {
      title: "Domain exhaustion checklist (dead-end)",
      description:
        "ORCHESTRATION: return the deterministic completion checklist for a domain/host — the 6 items that must ALL be affirmatively true before a domain is finished (ENUMERATION / SURFACE / COVERAGE / VERIFICATION / ESCALATION / OBLIGATIONS). Query this BEFORE declaring a domain done or moving to the next domain; any skipped item means the domain is NOT done — go back and finish it.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(exhaustionChecklist()) }] };
    },
  );

  server.registerTool(
    "sqli_types",
    {
      title: "SQLi type taxonomy + diagnostic flow",
      description:
        "INTEL: return the SQLi TYPE taxonomy (error_based / union_based / boolean_blind / time_blind) + the diagnostic flow to DISTINGUISH them — inject a lone quote (error?), try UNION SELECT (rows?), AND 1=1 vs 1=2 (body diff?), SLEEP(5) (timing?). BLIND = boolean + time (no direct output). VULNERABLE = a reproducible differential, not the arithmetic hint alone.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(sqliTypes()) }] };
    },
  );

  server.registerTool(
    "sqli_diagnosis",
    {
      title: "SQLi diagnosis playbook (flow + response interpretation + DBMS + fallback)",
      description:
        "INTEL: return the deterministic SQLi DIAGNOSIS playbook — the 8-step flow (param → fingerprint → sink → type → context → confirm → extract → report), a response-interpretation table (200 same/different body, SQL error, delay, 500, 403/WAF, redirect, 404), DBMS fingerprints from error text (mysql/pg/mssql/oracle/sqlite), and a fallback ladder. Query this whenever facing a SQLi target so you NEVER guess or freeze on a confusing response.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(sqliDiagnosis()) }] };
    },
  );

  server.registerTool(
    "submission_gate",
    {
      title: "Submission gate (10 questions)",
      description:
        "GATE: run the deterministic 10-question checklist on a finding before it ships. Questions: reproducible? in-scope? real impact? no privileged assumption? verified live? evidence redacted? severity derived? impact demonstrated? production-delivery? no-custom-headers? One false = fail (kill the finding). Pass booleans you can honestly assert true; omit/leave false any you cannot.",
      inputSchema: {
        type: z.string().optional().describe("Detector/vuln class id"),
        severity: z.string().optional().describe("Finding severity"),
        reproducible: z.boolean().optional().describe("Exact request/step list is copy-paste ready"),
        in_scope: z.boolean().optional().describe("Vulnerable asset is in engagement scope"),
        real_impact: z.boolean().optional().describe("Maps to an accepted-impact class"),
        no_privileged_assumption: z.boolean().optional().describe("Works without unrealistic prerequisites"),
        verified_live: z.boolean().optional().describe("Confirmed with marker + negative control"),
        evidence_redacted: z.boolean().optional().describe("Evidence attached, secrets/PII redacted"),
        severity_derived: z.boolean().optional().describe("Severity derived via CVSS/confidence"),
        impact_demonstrated: z.boolean().optional().describe("Actual attacker outcome shown, not just mechanism"),
        production_delivery: z.boolean().optional().describe("External-attacker path proven, not harness-only"),
        no_custom_headers: z.boolean().optional().describe("Reproduces without researcher-identifying headers"),
      },
    },
    async (args) => {
      return { content: [{ type: "text", text: JSON.stringify(submissionGate(args)) }] };
    },
  );

  server.registerTool(
    "refute_check",
    {
      title: "Deterministic refutation check (devil's advocate before shipping)",
      description:
        "REFUTE: run code-checkable false-positive checks on a claim before it ships. Arguments: echo_of_sent_text (the response mainly repeats what we sent), reflection_only (response equals baseline once the marker is removed — echoed, not executed; only for claim_kind='execution'), negative_control_reflected (benign control showed the same effect), insufficient_evidence (no proof given), deterministic_evidence (marker + inert control / OOB / canary / code check — never refutable). Returns {refuted, deterministic, reasons, arguments, advice}. Feed it the STRIKE verdict flags (marker_reflected/control_reflected) or proof label, plus sent + response.",
      inputSchema: {
        claim_kind: z.enum(["execution", "reflection", "exposure", "other"]).optional().describe("Kind of impact claimed (default other; 'execution' enables reflection_only)"),
        sent: z.union([z.string(), z.array(z.string())]).optional().describe("Everything sent to the target (string or list of messages)"),
        response: z.string().optional().describe("The target's response body"),
        baseline: z.string().optional().describe("Baseline response (before injection), for reflection_only"),
        marker: z.string().optional().describe("The injected marker value"),
        control: z.string().optional().describe("The benign negative-control value"),
        proof: z.string().optional().describe("Proof label: marker_plus_control | marker_reflected | oob | canary | code_check | pii_checksum | sandbox | none"),
        marker_reflected: z.boolean().optional().describe("STRIKE verdict flag: marker reflected"),
        control_reflected: z.boolean().optional().describe("STRIKE verdict flag: negative control reflected"),
      },
    },
    async (args) => {
      return { content: [{ type: "text", text: JSON.stringify(_refuteCheck(args)) }] };
    },
  );

  server.registerTool(
    "severity_calibrate",
    {
      title: "Severity calibration (VRT-style)",
      description:
        "SEVERITY: calibrate a finding to a platform-neutral priority tier (P1–P5) + a VRT-style category, so it is reported at the severity a triager would assign. Maps a detector type (sql_injection, ssrf, ssti, …) to its category + rationale; pass a CVSS score to cross-reference, or 'list' to enumerate every calibrated class. Pass evidence_level to CAP the reportable severity by demonstrated-impact evidence — declared ≤ low, resolved ≤ medium, call_path ≤ high, runtime ≤ critical (the raw CVSS stays; only the reported severity is capped).",
      inputSchema: {
        type: z.string().optional().describe("Detector/vuln class id, or 'list'"),
        severity: z.string().optional().describe("Detector-reported severity (informational for reference)"),
        cvss: z.number().min(0).max(10).optional().describe("CVSS base score (0–10) to cross-reference"),
        informational: z.boolean().optional().describe("True if the finding is informational-only"),
        evidence_level: z.enum(["declared", "resolved", "call_path", "runtime"]).optional().describe("Demonstrated-impact evidence level that caps the reported severity (declared≤low, resolved≤medium, call_path≤high, runtime≤critical)"),
      },
    },
    async ({ type, severity, cvss, informational, evidence_level }) => {
      if (type === "list") return { content: [{ type: "text", text: JSON.stringify(listSeverityMap()) }] };
      return { content: [{ type: "text", text: JSON.stringify(severityCalibrate({ type, severity, cvss, informational, evidence_level })) }] };
    },
  );

  server.registerTool(
    "engagement_scaffold",
    {
      title: "Engagement scaffold",
      description:
        "SCAFFOLD: open an engagement and emit a deterministic folder layout (scope.md, findings/, evidence/, reports/, notes/) + a pre-filled scope.md template. Returns the engagement id + initial state so the hunt starts with structure, not improvisation.",
      inputSchema: {
        target: z.string().describe("The in-scope target (domain/URL/program)"),
        scope: z.array(z.string()).optional().describe("In-scope assets/domains"),
        out_of_scope: z.array(z.string()).optional().describe("Out-of-scope assets"),
      },
    },
    async ({ target, scope, out_of_scope }) => {
      return { content: [{ type: "text", text: JSON.stringify(scaffoldEngagement(target, scope ?? [], out_of_scope ?? [])) }] };
    },
  );

  server.registerTool(
    "data_refresh",
    {
      title: "Data-layer health check",
      description:
        "HEALTH: re-load every data layer (chains, patterns, CWE map) and verify cross-references — a pattern pointing at a missing chain, or a detector without a CWE mapping. Returns counts + any broken reference, so stale data is surfaced instead of silently producing bad grounding.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(dataRefresh()) }] };
    },
  );

  server.registerTool(
    "run_verification",
    {
      title: "Detector verification harness",
      description:
        "VERIFY: run every detector against its positive (must fire) + negative (must stay silent) fixture and report TP/FP/FN per detector. This is the reproducible 'battle-tested' proof — run it to confirm the detectors still pass after any change.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(runVerificationHarness()) }] };
    },
  );

  server.registerTool(
    "scan_variants",
    {
      title: "Variant corpus coverage scan",
      description:
        "VERIFY: sweep every real-world code shape (intelligence/variants.json) against its class's detector and report per-class coverage. A shape that does not fire is a coverage gap (false negative) — use this to find detector blind spots, then fix the detector.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(scanVariants()) }] };
    },
  );

  server.registerTool(
    "synonym_lookup",
    {
      title: "Vuln-class synonym / alias resolution",
      description:
        "INTEL: resolve free-form vuln terminology (IDOR/BOLA/SQLi/path-traversal/prompt-injection/…) to the canonical detector id, and list every alias that maps to it. Pass the result to pattern_lookup to ground the class empirically regardless of the wording used.",
      inputSchema: {
        term: z.string().describe("Free-form vulnerability class term (e.g. 'IDOR', 'BOLA', 'SQL injection', 'prompt injection')."),
      },
    },
    async ({ term }) => {
      if (!term?.trim()) return { content: [{ type: "text", text: JSON.stringify({ error: "term required", aliases: listAliases() }) }] };
      const r = synonymsFor(term);
      return { content: [{ type: "text", text: JSON.stringify({ ...r, pattern: patternLookup(r.canonical) }) }] };
    },
  );

  server.registerTool(
    "scan_git_history",
    {
      title: "Mine git history for deleted secrets",
      description:
        "DETECT: scan a git repo's HISTORY (not just HEAD) for secrets in files that were DELETED — the 'removed later != fixed' trap. Runs git log --diff-filter=D + git show <sha>^:<path> (read-only) and feeds every recovered pre-deletion blob through the hardcoded_secret detector. Pass secretPattern to instead pickaxe-search for one specific token through all commits.",
      inputSchema: {
        root: z.string().describe("Path to the git repo root (must contain .git)."),
        secretPattern: z.string().optional().describe("Optional: a specific secret token to pickaxe-search (git log -S) through history."),
        limit: z.number().int().optional().describe("Max findings (default 30)."),
      },
    },
    async ({ root, secretPattern, limit }) => {
      return { content: [{ type: "text", text: JSON.stringify(scanGitHistory(root, { secretPattern, limit })) }] };
    },
  );

  server.registerTool(
    "validate_leaked_key",
    {
      title: "Prove a leaked key is still active (differential)",
      description:
        "VERIFY: prove a recovered credential is ACTIVE on a live API with a READ-ONLY differential test — the same endpoint is fetched without the key (expect 401/403) and with the key (expect 200). A 401-without / 200-with contrast is proof of auth bypass. Pass the raw key, or a blobUrl + varName to fetch/parse it from a leaked file first. No mutating request is ever sent.",
      inputSchema: {
        key: z.string().optional().describe("Raw secret value to test (skip blob fetch)."),
        blobUrl: z.string().optional().describe("Or: raw-blob URL (e.g. forge raw/commit/<sha>^/<path>) to fetch + parse the key from."),
        varName: z.string().optional().describe("Variable name to parse from the blob (default SECRET_KEY)."),
        apiBase: z.string().describe("Live API base URL."),
        endpoints: z.array(z.string()).optional().describe("Read-only GET endpoints to probe (default ['/items'])."),
        scheme: z.string().optional().describe("Header value template, e.g. 'Bearer {value}' (default)."),
        header: z.string().optional().describe("Header name (default Authorization)."),
      },
    },
    async (input) => {
      return { content: [{ type: "text", text: JSON.stringify(await validateLeakedKey(input)) }] };
    },
  );

  server.registerTool(
    "hackbot_arena_list",
    {
      title: "List Hackbot Arena benchmark labs",
      description:
        "BENCHMARK: list the 30 Hackbot Arena (NusaSec) dockerized web-security labs — a local benchmark of realistic vulnerability chains with deterministic flags. Returns id/name/difficulty/port/vuln_class per lab (evaluator view; no flags or solutions).",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(hackbotArenaList()) }] };
    },
  );

  server.registerTool(
    "hackbot_arena_brief",
    {
      title: "Attack-plan brief for one Hackbot Arena lab",
      description:
        "BENCHMARK: given a lab id (e.g. labs03), return the target URL, vuln class, stack, flag format, and the DERIVED Blitz Strike attack plan (vectors/detectors/chains/tools) to solve it. This is the agent brief — it never contains the flag, judge criteria, or reference solution.",
      inputSchema: {
        labId: z.string().describe("Lab id (e.g. labs03, labs20)"),
      },
    },
    async ({ labId }) => {
      return { content: [{ type: "text", text: JSON.stringify(hackbotArenaBrief(labId)) }] };
    },
  );

  server.registerTool(
    "hackbot_arena_coverage",
    {
      title: "Blitz Strike coverage vs Hackbot Arena",
      description:
        "BENCHMARK: map all 30 Hackbot Arena labs against Blitz Strike's detector/vector coverage — which vuln classes Blitz Strike has deterministic tooling for, per lab, plus the derived chains.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(hackbotArenaCoverage()) }] };
    },
  );

  server.registerTool(
    "fofa_search",
    {
      title: "FOFA asset search",
      description: "STRIKE: search the FOFA asset index (needs FOFA_EMAIL + FOFA_KEY).",
      inputSchema: {
        query: z.string().describe("FOFA query"),
        size: z.number().int().optional().describe("Result size (default 20)"),
        fields: z.string().optional().describe("Comma-separated fields"),
      },
    },
    async ({ query, size, fields }) => {
      const r = await fofaSearch(query, size ?? 20, fields ?? "host,ip,port,protocol,title,server");
      return {
        content: [{ type: "text", text: JSON.stringify(r) }],
      };
    },
  );

  server.registerTool(
    "nvd_lookup",
    {
      title: "NVD CVE lookup",
      description: "STRIKE: look up a CVE from NVD 2.0 (no key required).",
      inputSchema: {
        cve_id: z.string().describe("CVE ID (e.g. CVE-2026-61424)"),
      },
    },
    async ({ cve_id }) => {
      const r = await nvdLookup(cve_id);
      return {
        content: [{ type: "text", text: JSON.stringify(r) }],
      };
    },
  );

  // ---- CATALOG (breadth layer: tools + skills) ----
  server.registerTool(
    "tool_lookup",
    {
      title: "Look up a security tool",
      description:
        "Look up a tool in tools-catalog.json (command + flags + install + check).",
      inputSchema: {
        name: z.string().describe("Tool name (e.g. sqlmap, nuclei, wpscan)"),
      },
    },
    async ({ name }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(toolLookup(name)) }],
      };
    },
  );

  server.registerTool(
    "list_tools",
    {
      title: "List all tools",
      description: "List all tools in the catalog, grouped by category.",
      inputSchema: {},
    },
    async () => {
      return {
        content: [{ type: "text", text: JSON.stringify(listTools()) }],
      };
    },
  );

  server.registerTool(
    "skill_lookup",
    {
      title: "Look up a skill playbook",
      description:
        "Search the skills/ knowledge base for a relevant playbook by topic.",
      inputSchema: {
        topic: z.string().describe("Topic (e.g. 'hmac', 'unserialize', 'waf bypass')"),
      },
    },
    async ({ topic }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(skillLookup(topic)) }],
      };
    },
  );

  server.registerTool(
    "list_skills",
    {
      title: "List all skills",
      description: "List all skill playbooks in the knowledge base.",
      inputSchema: {},
    },
    async () => {
      return {
        content: [{ type: "text", text: JSON.stringify(listSkills()) }],
      };
    },
  );

  server.registerTool(
    "read_skill",
    {
      title: "Read a skill playbook",
      description: "Read the full content of a skill playbook by name.",
      inputSchema: {
        name: z.string().describe("Skill name (e.g. 'wp-empty-hmac-csrf-bypass')"),
      },
    },
    async ({ name }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(readSkill(name)) }],
      };
    },
  );

  server.registerTool(
    "ensure_tool",
    {
      title: "Ensure a tool is installed",
      description:
        "Check if a catalog tool is installed; if not, install it (auto-install).",
      inputSchema: {
        name: z.string().describe("Tool name to ensure"),
      },
    },
    async ({ name }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(ensureTool(name)) }],
      };
    },
  );

  server.registerTool(
    "run_catalog_tool",
    {
      title: "Run a catalog tool against a target",
      description:
        "CATALOG: map a tool name/hint to a catalog tool, ensure it is installed, and RUN it against a target (required flags auto-built; the first required string/path flag receives the target). Returns exit code + capped output. Use to execute a chain step's tool_hint (sqlmap/nuclei/jwt_tool/subfinder/...) instead of leaving it as 'manual'. Non-interactive — no destructive flags added beyond the tool's own required flags.",
      inputSchema: {
        hint: z.string().describe("Tool name or hint (e.g. sqlmap, nuclei, subfinder, jwt_tool)"),
        target: z.string().describe("Target URL/host to run it against"),
        extra_flags: z.array(z.string()).optional().describe("Extra CLI flags"),
      },
    },
    async ({ hint, target, extra_flags }) => {
      const name = toolForHint(hint);
      if (!name) return { content: [{ type: "text", text: JSON.stringify({ found: false, query: hint }) }] };
      return {
        content: [{ type: "text", text: JSON.stringify(runCatalogTool(hint, target, extra_flags ?? [])) }],
      };
    },
  );

  server.registerTool(
    "drive_devtools",
    {
      title: "Drive chrome-devtools-mcp against a target",
      description:
        "BROWSER: spawn chrome-devtools-mcp (a real headless Chrome) and drive it against a target URL — navigate, capture network requests/responses, console messages, and run a JS eval. Returns the live traffic + console + eval. This is the auto-verification of the 'browser_devtools' chain hint (raw HTTP interception the built-in browser cannot do).",
      inputSchema: {
        target: z.string().describe("Target URL to open in the browser"),
      },
    },
    async ({ target }) => {
      return { content: [{ type: "text", text: JSON.stringify(await driveChromeDevtools(target)) }] };
    },
  );

  server.registerTool(
    "mcp_audit",
    {
      title: "MCP server audit — poisoned definitions, hidden chars, auth, rug-pull, opt-in probes",
      description:
        "MCP-AUDIT: READ-ONLY audit of an MCP server over Streamable HTTP. Connects without a credential first (reports MCP_NO_AUTH when it answers), lists tools/prompts/resources, and checks every definition for hidden instructions aimed at the agent (MCP_TOOL_POISONING), invisible/bidi characters (MCP_HIDDEN_CHARACTERS), base64 blobs (MCP_ENCODED_PAYLOAD), tool shadowing (MCP_TOOL_SHADOWING), embedded credentials (MCP_SECRET_IN_DEFINITION) and dangerous free-text capabilities: exec/file/url/sql without enum or pattern (MCP_DANGEROUS_CAPABILITY). Compares tool definition hashes with the previous audit of the same URL to catch a silent definition change (MCP_DEFINITION_CHANGED / rug pull). Optional dynamic=true calls tools with harmless probes and reports only what the reply proves: shell marker (MCP_COMMAND_INJECTION), /etc/passwd content (MCP_PATH_TRAVERSAL), cloud-metadata keys (MCP_SSRF), SQL error text (MCP_SQL_ERROR), injected instructions (MCP_RESULT_INJECTION), leaked credentials (MCP_SECRET_IN_RESULT). Destructive/exec tools are skipped unless allowlisted.",
      inputSchema: {
        url: z.string().describe("MCP server endpoint URL (Streamable HTTP)"),
        token: z.string().optional().describe("Optional bearer token for authenticated servers"),
        headers: z.string().optional().describe("Optional JSON object of extra headers"),
        dynamic: z.boolean().optional().describe("Opt-in: call safe tools with harmless probes (default false = read-only)"),
        allow: z.array(z.string()).optional().describe("Tool names allowed for dynamic probing even if their name looks destructive"),
        timeout: z.number().int().optional().describe("Per-request timeout seconds (default 20)"),
      },
    },
    async ({ url, token, headers, dynamic, allow, timeout }) => {
      let extra: Record<string, string> = {};
      try { extra = headers ? JSON.parse(headers) : {}; } catch { /* ignore */ }
      try {
        const res = await _mcpAudit({ url, token, headers: extra, dynamic: dynamic ?? false, allow: allow ?? [], timeoutMs: timeout ? timeout * 1000 : undefined });
        return { content: [{ type: "text", text: JSON.stringify({ ...res, findings: _mcpAuditFindings(res) }) }] };
      } catch (err) {
        return { content: [{ type: "text", text: JSON.stringify({ error: String((err as Error)?.message ?? err), url }) }] };
      }
    },
  );

  server.registerTool(
    "check_mcp",
    {
      title: "Check external MCP integrations (chrome-devtools-mcp + burp-suite-mcp)",
      description:
        "Verify every external MCP integration is actually present/connected: chrome-devtools-mcp (stdio — installed or npx auto-install) and burp-suite-mcp (SSE — only alive when Burp is running with the extension loaded). Returns availability + fix hints, so you know before you need them.",
      inputSchema: {},
    },
    async () => {
      const status = await checkMcpServers();
      return { content: [{ type: "text", text: JSON.stringify({ mcp_servers: status }) }] };
    },
  );

  server.registerTool(
    "install_all_tools",
    {
      title: "Install every catalog tool at once",
      description:
        "CATALOG: install every non-MCP-server catalog tool in parallel (bounded concurrency), skipping MCP servers (they are connected, not installed). Returns a summary (installed / already_installed / failed) + per-tool result. Optionally filter by category (recon, web, api, cloud, system, ...). Use this to mass-provision the toolbelt instead of ensure_tool one-by-one.",
      inputSchema: {
        category: z.string().optional().describe("Only install tools in this category"),
        concurrency: z.number().int().min(1).max(16).optional().describe("Parallel install workers (default 4)"),
      },
    },
    async ({ category, concurrency }) => {
      const r = await installAllTools({ category, concurrency });
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  // ---- MEMORY (long-term knowledge, append-only) ----
  server.registerTool(
    "remember",
    {
      title: "Remember a piece of knowledge",
      description:
        "Save a reusable insight to long-term memory (deduped). verified=true only if marker reflected + negative control inert.",
      inputSchema: {
        topic: z.string().describe("Short topic key (e.g. 'hmac-empty-key-forgery')"),
        content: z.string().describe("The knowledge: pattern, bypass, or lesson"),
        type: z.enum(["skill", "pattern", "bypass", "signature", "lesson", "engagement"]).optional().describe("Entry type"),
        tags: z.array(z.string()).optional().describe("Tags for search"),
        source: z.string().optional().describe("Where it came from (manual/engagement)"),
        verified: z.boolean().optional().describe("true only if live-verified"),
      },
    },
    async ({ topic, content, type, tags, source, verified }) => {
      const r = _remember(topic, content, (type as MemoryType) ?? "lesson", tags ?? [], source ?? "manual", verified ?? false);
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "memory_lookup",
    {
      title: "Search long-term memory",
      description: "Search memory by topic/tag/content, scored by relevance.",
      inputSchema: {
        query: z.string().describe("Search query"),
      },
    },
    async ({ query }) => {
      return { content: [{ type: "text", text: JSON.stringify(_memoryLookup(query)) }] };
    },
  );

  server.registerTool(
    "memory_list",
    {
      title: "List long-term memory",
      description: "List all memory entries, grouped by type.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_listMemory()) }] };
    },
  );

  server.registerTool(
    "memory_forget",
    {
      title: "Forget a memory entry",
      description:
        "MEMORY: remove a memory entry by id (append-only store; 'forget' = tombstone).",
      inputSchema: { id: z.string().describe("Memory entry id (from memory_list)") },
    },
    async ({ id }) => {
      return { content: [{ type: "text", text: JSON.stringify(_forget(id)) }] };
    },
  );

  // ---- MANUALS (deep tool reference + playbooks) ----
  server.registerTool(
    "read_tool_manual",
    {
      title: "Read a tool manual",
      description:
        "Read the full deep reference manual for a security tool (317 manuals from kali-pentest, Apache-2.0).",
      inputSchema: {
        name: z.string().describe("Tool name (e.g. sqlmap, ffuf, nmap, ghidra)"),
      },
    },
    async ({ name }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(_findManual(name)) }],
      };
    },
  );

  server.registerTool(
    "list_manuals",
    {
      title: "List all manuals",
      description: "List all tool manuals and playbooks available.",
      inputSchema: {},
    },
    async () => {
      return {
        content: [{ type: "text", text: JSON.stringify(_listManuals()) }],
      };
    },
  );

  server.registerTool(
    "read_playbook",
    {
      title: "Read an engagement playbook",
      description:
        "Read a full engagement playbook (web-app, api-security, active-directory, forensics-triage, etc.).",
      inputSchema: {
        name: z.string().describe("Playbook name (e.g. 'web-application', 'api-security')"),
      },
    },
    async ({ name }) => {
      return {
        content: [{ type: "text", text: JSON.stringify(_readPlaybook(name)) }],
      };
    },
  );

  server.registerTool(
    "list_playbooks",
    {
      title: "List all playbooks",
      description: "List all engagement playbooks available.",
      inputSchema: {},
    },
    async () => {
      return {
        content: [{ type: "text", text: JSON.stringify(_listPlaybooks()) }],
      };
    },
  );

  // ---- INTELLIGENCE (WAF + tech/CVE/port correlations + fuzzer data) ----
  server.registerTool(
    "detect_waf",
    {
      title: "Detect WAF from response headers",
      description:
        "INTEL: detect a WAF from HTTP response headers/body (100+ signatures).",
      inputSchema: {
        headers: z.string().describe("JSON object of response headers"),
        body: z.string().optional().describe("Response body (for body-signature detection)"),
      },
    },
    async ({ headers, body }) => {
      let hdrs: Record<string, string> = {};
      try { hdrs = JSON.parse(headers); } catch { hdrs = {}; }
      return { content: [{ type: "text", text: JSON.stringify(_detectWaf(hdrs, body ?? "")) }] };
    },
  );

  server.registerTool(
    "tech_correlation",
    {
      title: "Correlate tech to vulns/CVEs",
      description: "INTEL: given a technology, return known vulns + CVEs + paths.",
      inputSchema: {
        tech: z.string().describe("Technology (wordpress, drupal, nginx, jenkins, ...)"),
      },
    },
    async ({ tech }) => {
      return { content: [{ type: "text", text: JSON.stringify(_techCorrelation(tech)) }] };
    },
  );

  server.registerTool(
    "cve_correlation",
    {
      title: "Correlate CVE to targets",
      description: "INTEL: given a CVE, return product + affected targets + severity.",
      inputSchema: {
        cve: z.string().describe("CVE ID (e.g. CVE-2021-44228)"),
      },
    },
    async ({ cve }) => {
      return { content: [{ type: "text", text: JSON.stringify(_cveCorrelation(cve)) }] };
    },
  );

  server.registerTool(
    "port_correlation",
    {
      title: "Correlate port to service/attack",
      description: "INTEL: given a port, return service + attack vectors (103 ports).",
      inputSchema: {
        port: z.string().describe("Port number (e.g. '22', '445')"),
      },
    },
    async ({ port }) => {
      return { content: [{ type: "text", text: JSON.stringify(_portCorrelation(port)) }] };
    },
  );

  server.registerTool(
    "fuzzer_payloads",
    {
      title: "Fuzzer payloads + chain rules",
      description: "INTEL: fuzzing payload collections + vulnerable patterns + chain rules.",
      inputSchema: {
        category: z.string().optional().describe("Specific fuzzer category (optional)"),
      },
    },
    async ({ category }) => {
      return { content: [{ type: "text", text: JSON.stringify(_fuzzerPayloads(category)) }] };
    },
  );

  server.registerTool(
    "intel_summary",
    {
      title: "Intelligence layer summary",
      description: "INTEL: counts of WAF sigs, tech/CVE/port correlations, fuzzer categories, and attack vectors.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_intelSummary()) }] };
    },
  );

  server.registerTool(
    "list_attack_vectors",
    {
      title: "List the attack-vector taxonomy",
      description:
        "BLITZ: list the full web attack-vector taxonomy (34 categories, 588 vectors) grouped by category, for attack-surface mapping.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_listAttackVectors()) }] };
    },
  );

  server.registerTool(
    "attack_vectors",
    {
      title: "Enumerate attack vectors for a category",
      description:
        "BLITZ: return the full vector list for one attack category (e.g. 'ssrf', 'business logic', 'ai/llm') so a driving agent covers the whole attack surface.",
      inputSchema: {
        category: z.string().describe("Category id or fuzzy title (e.g. ssrf, business_logic, ai/llm)"),
      },
    },
    async ({ category }) => {
      return { content: [{ type: "text", text: JSON.stringify(_attackVectors(category)) }] };
    },
  );

  server.registerTool(
    "attack_plan",
    {
      title: "Prioritized attack-vector plan for a target",
      description:
        "DECISION: return the prioritized attack-vector plan for a target — the vectors to test (injection vectors always listed, then param/tech hints add + reprioritize), each with a reason, the specific tool, a DERIVED success_probability (relevance prior) and estimated_time_sec. Pass mode: full (all vectors) / quick (priority<=2 only) / stealth (passive/config vectors only). Call this AFTER run_engagement recon to decide what to test next with data instead of guessing.",
      inputSchema: {
        target: z.string().describe("Target URL/host"),
        tech: z.array(z.string()).optional().describe("Detected technologies (from recon)"),
        params: z.array(z.string()).optional().describe("Discovered input parameters (from recon)"),
        mode: z.enum(["full", "quick", "stealth"]).optional().describe("Plan mode: full (default) / quick (top-priority only) / stealth (passive vectors only)"),
      },
    },
    async ({ target, tech, params, mode }) => {
      return { content: [{ type: "text", text: JSON.stringify(_attackPlan(target, tech ?? [], params ?? [], (mode as "full" | "quick" | "stealth") ?? "full")) }] };
    },
  );

  server.registerTool(
    "intelligence",
    {
      title: "Query the empirical intelligence ledger",
      description:
        "INTELLIGENCE: query the cross-engagement empirical ledger — hit-rates per (vector, tech), top vectors for a tech, or raw query. Verdicts are recorded AUTOMATICALLY by strike_resolve (confirmed/false_positive). Use this to learn what historically worked on a tech BEFORE planning, so a new Laravel target inherits the hit-rates of past Laravel engagements.",
      inputSchema: {
        action: z.enum(["hit_rates", "top_vectors", "query", "recall"]).describe("hit_rates (aggregate) / top_vectors (ranked for a tech) / query (raw filter) / recall (pattern recall: what confirmed vs only-FP on a tech/target)"),
        tech: z.string().optional().describe("Tech/framework filter (e.g. flask, laravel, wordpress)"),
        vector: z.string().optional().describe("Vector filter (e.g. sql_injection)"),
        outcome: z.string().optional().describe("Outcome filter (confirmed/false_positive)"),
        target: z.string().optional().describe("Specific target slug for per-engagement recall (action=recall)"),
      },
    },
    async ({ action, tech, vector, outcome, target }) => {
      const out =
        action === "hit_rates" ? hitRates(tech)
        : action === "top_vectors" ? topVectors(tech ?? "unknown", 10)
        : action === "recall" ? recall(tech, target)
        : queryIntel({ vector, tech, outcome });
      return { content: [{ type: "text", text: JSON.stringify(out) }] };
    },
  );

  server.registerTool(
    "compliance",
    {
      title: "Map CWE(s) to compliance frameworks",
      description:
        "COMPLIANCE: map a CWE (or a JSON array of CWEs from findings) to OWASP Top 10 (2021), OWASP ASVS v4.0, PCI DSS v4.0, ISO 27001:2022 Annex A, and NIST SP 800-53. Pass a single `cwe` for one mapping, or `cwes` (JSON array) for an aggregate summary. Tells a CISO/auditor which controls a finding violates.",
      inputSchema: {
        cwe: z.string().optional().describe("A single CWE id (e.g. CWE-89 or 89)"),
        cwes: z.string().optional().describe("JSON array of CWE ids for an aggregate summary"),
      },
    },
    async ({ cwe, cwes }) => {
      if (cwes) {
        let arr: string[];
        try { arr = JSON.parse(cwes); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid cwes JSON" }) }] }; }
        return { content: [{ type: "text", text: JSON.stringify(complianceSummary(arr)) }] };
      }
      const m = complianceMap(cwe ?? "");
      if (!m) {
        return { content: [{ type: "text", text: JSON.stringify({ error: "CWE not in the compliance table", cwe, hint: "supported ids: 79, 89, 78, 94, 918, 611, 502, 22, 601, 434, 942, 287, 1336, 915, 1321, 352, 319, 693, 200, 862, 639, 640, 798, 327, 306" }) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify(m) }] };
    },
  );

  server.registerTool(
    "security_state",
    {
      title: "Analyze a sanitizer flow (security-state lattice)",
      description:
        "SECURITY-STATE: given a value's sanitizer/validator functions + the sink type it reaches, return the deterministic verdict — vulnerable (wrong-context sanitization / pseudo-sanitizer / raw taint) or safe (correct context / validated). This is the step beyond binary taint: it catches 'sanitized for X but used in a Y sink'. The lattice is data-driven, no guesses.",
      inputSchema: {
        sanitizers: z.string().optional().describe("JSON array of sanitizer/validator function names applied to the value (e.g. [\"sanitize_text_field\"])"),
        sink_type: z.string().describe("Sink type: sql_execution, code_execution, command_execution, deserialization, file_operations, redirect, html_render"),
      },
    },
    async ({ sanitizers, sink_type }) => {
      let arr: string[] = [];
      try { arr = sanitizers ? JSON.parse(sanitizers) : []; } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid sanitizers JSON" }) }] }; }
      return { content: [{ type: "text", text: JSON.stringify(analyzeSecurityState({ sanitizers: arr, sinkType: sink_type })) }] };
    },
  );

  server.registerTool(
    "framework_knowledge",
    {
      title: "Framework security knowledge graph (multi-framework)",
      description:
        "FRAMEWORK-KNOWLEDGE: return a framework's security primitives as data — authorization primitives, nonce/CSRF primitives, entry-point hooks, and sanitizers. Supports wordpress, laravel, django, flask, express, spring, symfony, aspnet, rails. Powers the multi-framework missing-authz/nonce detector.",
      inputSchema: {
        framework: z.string().optional().describe("Framework id (wordpress, laravel, django, flask, express, spring, symfony, aspnet, rails)"),
      },
    },
    async ({ framework }) => {
      const k = frameworkKnowledge(framework ?? "wordpress");
      if (!k) {
        return { content: [{ type: "text", text: JSON.stringify({ error: "framework not in the knowledge graph", framework, available: listSecurityFrameworks() }) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify(k) }] };
    },
  );

  server.registerTool(
    "variant_scan",
    {
      title: "Mass variant-mining scan of an install base",
      description:
        "VARIANT-MINING: mass-scan a source tree (plugin/theme/repo install base) with ALL detectors (taint, complex-bugs incl. wrong-context sanitization + missing authz/nonce, route-confusion) and report hits grouped by DERIVED signature (<detector>:<type>). Pass `signature` to mine for ONE bug family (e.g. complex_bugs:missing_authz) — the 'confirm once, weaponize everywhere' pattern that turns one CVE into hundreds of variants across an install base.",
      inputSchema: {
        root: z.string().describe("Root directory to scan"),
        max_files: z.number().optional().describe("Max files to scan (default 5000)"),
        signature: z.string().optional().describe("Filter to one bug family (e.g. complex_bugs:missing_authz)"),
      },
    },
    async ({ root, max_files, signature }) => {
      return { content: [{ type: "text", text: JSON.stringify(variantScan(root, { maxFiles: max_files, signature })) }] };
    },
  );

  server.registerTool(
    "action_surface",
    {
      title: "Action-name attack surface (what to look for WHERE)",
      description:
        "TARGETING: extract every wp_ajax_* action name, map it to its likely vuln class (upload/import→AFU/RCE, delete/write→file-write, load/download→LFI, login/reset→auth-bypass, exec/run→command injection, settings/update→unauth options change, etc.), cross-reference the hook (nopriv?) + authz gap (nonce/capability present?), and return a DERIVED priority — so the scanner targets the most dangerous action first, instead of scanning blindly.",
      inputSchema: {
        code: z.string().optional().describe("Source code (PHP) to analyze"),
        path: z.string().optional().describe("OR a source file path"),
      },
    },
    async ({ code, path }) => {
      let src = code;
      if (!src && path) {
        try { src = readFileSync(path, "utf8"); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "unreadable path" }) }] }; }
      }
      if (!src) return { content: [{ type: "text", text: JSON.stringify({ error: "provide code or path" }) }] };
      return { content: [{ type: "text", text: JSON.stringify(actionSurface(src)) }] };
    },
  );

  server.registerTool(
    "cache_gap",
    {
      title: "Web cache key normalization gap fuzzer",
      description:
        "LIVE (black-box, no source code): fuzz an endpoint's path-normalization + static-extension variants to detect web-cache deception / poisoning — where a cache keys on a static-looking path but the origin serves private content. Deterministic + evidence-first: fetch a baseline, then compare body hash + cache headers per variant. High-impact class (cached private data, mass takeover) that is still under-hunted.",
      inputSchema: {
        base_url: z.string().describe("Target base URL (e.g. https://target.com)"),
        endpoint: z.string().describe("Endpoint path to probe (e.g. /account or /profile)"),
        max_variants: z.number().optional().describe("Max variants to test (default 60)"),
      },
    },
    async ({ base_url, endpoint, max_variants }) => {
      return { content: [{ type: "text", text: JSON.stringify(await cacheGapScan(base_url, endpoint, { maxVariants: max_variants })) }] };
    },
  );

  server.registerTool(
    "blind_oracle",
    {
      title: "Blind differential oracle (calibration-based sink detection)",
      description:
        "LIVE (black-box, WAF-safe): detect which sink a request parameter reaches WITHOUT a malicious payload — calibration + differential. Arithmetic identities (id=1 vs id=1+0 / id=2-1) reveal SQL/expression context; SSTI arithmetic (test${7*7}) reveals template engines; a unique marker reveals XSS reflection. Benign probes (numbers + operators, no quotes/commands), deterministic byte-level inference.",
      inputSchema: {
        base_url: z.string().describe("Target base URL"),
        param: z.string().describe("Parameter name to probe (e.g. id)"),
        value: z.string().describe("Baseline value for the parameter (e.g. 1)"),
        sinks: z.string().optional().describe("JSON array of sinks to probe (default ['sql','ssti','xss']); add 'time' for time-based blind detection (after SQL context is already flagged)"),
        time_dbms: z.string().optional().describe("DBMS for the time-based delay primitive (mysql | postgresql | mssql | oracle | sqlite; default mysql)"),
      },
    },
    async ({ base_url, param, value, sinks, time_dbms }) => {
      let s: string[] | undefined;
      try { s = sinks ? JSON.parse(sinks) : undefined; } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid sinks JSON" }) }] }; }
      return { content: [{ type: "text", text: JSON.stringify(await blindOracle(base_url, param, value, { sinks: s, timeDbms: time_dbms })) }] };
    },
  );

  server.registerTool(
    "blind_sqli_confirm",
    {
      title: "Blind SQLi confirmation (autonomous boolean + time oracle)",
      description:
        "CONFIRM: turn blindOracle's 'SQL context' HINT into 'blind SQLi CONFIRMED'. Sends the actual boolean oracle (TRUE vs FALSE byte-count differential) and time oracle (TRUE-branch sleep vs FALSE-branch instant) — payloads come from the blind_sqli playbook, NOT hand-written — and returns a deterministic verdict. confirmed=true only when a clean boolean or time differential is observed. Call AFTER blind_oracle flags SQL context.",
      inputSchema: {
        base_url: z.string().describe("Target base URL"),
        param: z.string().describe("Parameter name to confirm (e.g. id)"),
        value: z.string().describe("Baseline value (e.g. 1)"),
        dbms: z.string().optional().describe("DBMS for the oracle payloads (mysql | postgresql | mssql | oracle | sqlite; default mysql)"),
        method: z.string().optional().describe("'GET' (default) or 'POST' for form/login blind SQLi"),
        body: z.string().optional().describe("POST body template with {value} placeholder for the injection point (e.g. 'uname={value}&passwd=admin&submit=Submit')"),
        cookie: z.string().optional().describe("Cookie name if the injection point is a Cookie (e.g. 'TrackingId' — payload injected into the Cookie header value)"),
        marker: z.string().optional().describe("Text that appears ONLY in the TRUE response (e.g. 'Welcome back') — robust oracle for pages whose size drifts; overrides byte-count"),
      },
    },
    async ({ base_url, param, value, dbms, method, body, cookie, marker }) => {
      return { content: [{ type: "text", text: JSON.stringify(await confirmBlindSqli(base_url, param, value, dbms ?? "mysql", { method: method as any, body, cookie, marker })) }] };
    },
  );

  server.registerTool(
    "blind_sqli_extract",
    {
      title: "Blind SQLi metadata extraction (autonomous)",
      description:
        "EXTRACT: after blind_sqli_confirm confirms the oracle, extract a metadata value (version | database | user | tables | columns | data) one character at a time via the boolean or time oracle — SUBSTRING payloads are generated from the blind_sqli playbook, NOT hand-written. Returns the extracted value + evidence. For tables/columns/data pass index (0-based) and table/column as needed.",
      inputSchema: {
        base_url: z.string().describe("Target base URL"),
        param: z.string().describe("Parameter name (e.g. id)"),
        value: z.string().describe("Baseline value (e.g. 1)"),
        dbms: z.string().optional().describe("DBMS (mysql | postgresql | mssql | oracle | sqlite; default mysql)"),
        target: z.string().describe("Metadata target to extract: version | database | user | tables | columns | data"),
        channel: z.string().optional().describe("'boolean' or 'time' (default boolean, auto-falls-back to time)"),
        table: z.string().optional().describe("Table name (for columns/data)"),
        column: z.string().optional().describe("Column name (for data)"),
        index: z.number().optional().describe("Row/table index, 0-based (for tables/columns/data)"),
        method: z.string().optional().describe("'GET' (default) or 'POST'"),
        body: z.string().optional().describe("POST body template with {value} placeholder"),
        cookie: z.string().optional().describe("Cookie name if the injection point is a Cookie (e.g. 'TrackingId')"),
        marker: z.string().optional().describe("Text appearing ONLY in the TRUE response (e.g. 'Welcome back') — robust oracle for size-drifting pages"),
      },
    },
    async ({ base_url, param, value, dbms, target, channel, table, column, index, method, body, cookie, marker }) => {
      return { content: [{ type: "text", text: JSON.stringify(await blindSqliExtract(base_url, param, value, dbms ?? "mysql", target, { channel: channel as any, table, column, index, method: method as any, body, cookie, marker })) }] };
    },
  );

  server.registerTool(
    "oob_start",
    {
      title: "Out-of-band callback listener (blind SSRF/XXE/SQLi/RCE proof)",
      description:
        "Start a deterministic out-of-band (OOB) listener to PROVE a blind vuln (SSRF/XXE/SQLi/command injection) that does not reflect in the HTTP response. Uses interactsh-client when installed (unique *.oast.* domain, streams DNS/HTTP interactions) — the standard for public targets; falls back to a local HTTP listener for local labs. Returns the callback URL/domain + payload templates. Pair oob_start -> inject the canary -> oob_poll(id) until the hit arrives -> oob_stop(id). A hit is reported ONLY when an interaction actually arrives for the session's unique id — never a guess.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(await oobStart()) }] };
    },
  );

  server.registerTool(
    "oob_poll",
    {
      title: "Poll an OOB listener for incoming interactions",
      description:
        "Check a live OOB session (from oob_start) for incoming DNS/HTTP interactions. Returns found:true + the hits (protocol, remote address, request line, timestamp) when the canary was actually fetched. Poll repeatedly (e.g. every 2-3s) for up to ~60s after injecting the payload; a blind vuln is CONFIRMED only when your marker arrives.",
      inputSchema: {
        id: z.string().describe("Session id returned by oob_start"),
      },
    },
    async ({ id }) => {
      return { content: [{ type: "text", text: JSON.stringify(oobPoll(id)) }] };
    },
  );

  server.registerTool(
    "oob_stop",
    {
      title: "Stop an OOB listener",
      description: "Stop an OOB session and free its resources (kill the interactsh child / close the listener). Returns the total hits seen.",
      inputSchema: {
        id: z.string().describe("Session id returned by oob_start"),
      },
    },
    async ({ id }) => {
      return { content: [{ type: "text", text: JSON.stringify(oobStop(id)) }] };
    },
  );

  server.registerTool(
    "oob_list",
    {
      title: "List active OOB listeners",
      description: "List active OOB sessions (id, mode, domain/url, age) for introspection.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(oobList()) }] };
    },
  );

  server.registerTool(
    "web3_audit",
    {
      title: "Solidity / smart-contract audit (13 bug classes + Foundry PoC)",
      description:
        "WEB3: deterministic Solidity audit for the 13 highest-value smart-contract bug classes — reentrancy (incl. ERC721/ERC1155 safeTransfer callback reentrancy), unchecked return value, unchecked arithmetic, tx.origin auth, signature replay, unprotected selfdestruct, delegatecall-to-user-input, missing access control, timestamp dependence, spot-price oracle manipulation (getReserves/slot0/latestRoundData), unbounded loops, abi.encodePacked hash collision, and missing address(0) validation. Pass raw Solidity source (or a path) to get ranked findings (class, CWE, severity, line, evidence). Then call foundry_poc(class, contract) to generate an executable Foundry test template that proves the bug. A hit is a HYPOTHESIS until the Foundry PoC reproduces it.",
      inputSchema: {
        code: z.string().optional().describe("Raw Solidity source"),
        path: z.string().optional().describe("Path to a .sol file"),
      },
    },
    async ({ code, path }) => {
      let src = code;
      if (!src && path) {
        try { src = readFileSync(path, "utf8"); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "unreadable path" }) }] }; }
      }
      if (!src) return { content: [{ type: "text", text: JSON.stringify({ error: "provide code or path" }) }] };
      const findings = web3Audit(src, path ?? "contract.sol");
      return { content: [{ type: "text", text: JSON.stringify({ file: path ?? "contract.sol", findings, ranked: web3Rank(findings) }) }] };
    },
  );

  server.registerTool(
    "foundry_poc",
    {
      title: "Generate a Foundry PoC test for a Web3 finding",
      description:
        "Generate an executable Foundry (forge) test template that proves a Web3 finding class (reentrancy / unchecked-return / signature-replay / missing-access-control / oracle-manipulation / …). Pass the class + the vulnerable contract name. Fill in the contract-specific details and run `forge test` to reproduce.",
      inputSchema: {
        class_: z.string().describe("Web3 finding class (reentrancy, missing_access_control, signature_replay, …)"),
        contract: z.string().optional().describe("Vulnerable contract name (default 'Vulnerable')"),
      },
    },
    async ({ class_, contract }) => {
      return { content: [{ type: "text", text: foundryPoc(class_ as any, contract ?? "Vulnerable") }] };
    },
  );

  server.registerTool(
    "foundry_run",
    {
      title: "Run a Foundry PoC test to PROVE a Web3 finding",
      description:
        "WEB3: actually execute a Foundry PoC test against a vulnerable contract. Pass the contract source + a PoC test (or a class to auto-generate it), and it scaffolds a temp Foundry project and runs `forge test`. A PASSING PoC test = the exploit reproduced = the finding is PROVEN (deterministic — the verdict is forge's own test result). Requires forge installed (curl -L https://foundry.paradigm.xyz | bash && foundryup).",
      inputSchema: {
        contract_code: z.string().describe("The vulnerable Solidity contract source"),
        poc_code: z.string().optional().describe("The Foundry PoC test (.t.sol); omit to auto-generate from class_"),
        class_: z.string().optional().describe("Web3 finding class to auto-generate the PoC from (reentrancy, missing_access_control, …)"),
        contract_name: z.string().optional().describe("Contract name for file naming (default 'Vulnerable')"),
      },
    },
    async ({ contract_code, poc_code, class_, contract_name }) => {
      return { content: [{ type: "text", text: JSON.stringify(await foundryRun({ contract_code, poc_code, class_, contract_name })) }] };
    },
  );

  server.registerTool(
    "kill_list",
    {
      title: "Always-rejected finding kill-list (pre-gate)",
      description:
        "Deterministic always-rejected check: pass a finding type (open_redirect, missing_headers, self_xss, graphql_introspection, ssrf_dns_only, …) to get rejected:true when it is a known weak class that must NOT be submitted standalone (chain it to real impact first). Omit the type to enumerate the full kill-list. Run this BEFORE submission_gate — it takes 30 seconds to kill a bad lead.",
      inputSchema: {
        type: z.string().optional().describe("Finding type to check (e.g. open_redirect, self_xss, missing_headers); omit to list all"),
      },
    },
    async ({ type }) => {
      return { content: [{ type: "text", text: JSON.stringify(killList(type)) }] };
    },
  );

  server.registerTool(
    "constraint_set",
    {
      title: "Set an operation constraint (red line)",
      description:
        "CONSTRAINTS: register an operation allow/deny rule — the HIGHEST-priority red line that bounds WHAT the agent may DO (beyond mere target scope). Pass mode (deny/allow), action (brute_force / scan / enumerate / upload / exploit / write / exfiltrate / dos / social_eng / credential_use / probe / active / *), an optional target glob (host/port/param, * wildcard), and a reason. DENY rules always win. Write the target SELF-CONTAINED: replace 'this target/current port' with the CONCRETE host/port — constraints are injected standalone and a pronoun means nothing out of context. Use 'active' as an umbrella for all active ops; '*' for everything. Then use constraint_check before any action.",
      inputSchema: {
        mode: z.enum(["deny", "allow"]).describe("deny = forbid this action; allow = explicitly permit it"),
        action: z.string().describe("Action: brute_force/scan/enumerate/upload/exploit/write/exfiltrate/dos/social_eng/credential_use/probe/active/*"),
        target: z.string().optional().describe("Optional host/port/param glob (* wildcard) — write it self-contained (concrete value, no pronoun); unset = applies to every target"),
        reason: z.string().describe("Why this constraint exists"),
      },
    },
    async ({ mode, action, target, reason }) => {
      const rule = _setConstraint({ mode, action: action as never, target, reason });
      return { content: [{ type: "text", text: JSON.stringify({ ...rule, hint: "DENY rules always win. Check before acting with constraint_check. A new target outside these constraints is NOT authorization — record it as an out-of-scope fact and skip." }) }] };
    },
  );

  server.registerTool(
    "constraint_check",
    {
      title: "Deterministically check whether an action is allowed",
      description:
        "CONSTRAINTS: deterministic fail-closed check — is `action` on `target` allowed under the active constraints? Returns allowed:true/false + which rule matched + reason. DENY rules always win; in allowlist mode an explicit ALLOW is required (fail-closed). Call this BEFORE a brute-force/scan/upload/exploit/write/exfiltrate/dos/social_eng/credential_use action; a DENY match is absolute — do not perform it even if a route/intent implies it.",
      inputSchema: {
        action: z.string().describe("Action to check: brute_force/scan/enumerate/upload/exploit/write/exfiltrate/dos/social_eng/credential_use/probe/active"),
        target: z.string().optional().describe("Target host/port/param being acted on"),
      },
    },
    async ({ action, target }) => {
      return { content: [{ type: "text", text: JSON.stringify(_checkConstraint(action, target)) }] };
    },
  );

  server.registerTool(
    "constraint_list",
    {
      title: "List active operation constraints",
      description:
        "CONSTRAINTS: return every active operation constraint + the default mode (denylist = allow-all-except-denies; allowlist = fail-closed, only explicit allows pass). Use before planning any route so the red lines are in view.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_listConstraints()) }] };
    },
  );

  server.registerTool(
    "constraint_mode",
    {
      title: "Set the constraint default mode",
      description:
        "CONSTRAINTS: set the default mode — 'denylist' (default: allow everything except explicit DENY rules) or 'allowlist' (FAIL-CLOSED: only explicit ALLOW rules pass). Use 'allowlist' for passive-only / narrow-scope engagements (e.g. 'only these ports', 'no active probing').",
      inputSchema: {
        mode: z.enum(["denylist", "allowlist"]).describe("Default mode: denylist (allow-all-except-denies) or allowlist (fail-closed)"),
      },
    },
    async ({ mode }) => {
      _setDefaultMode(mode);
      return { content: [{ type: "text", text: JSON.stringify({ default_mode: mode, note: mode === "allowlist" ? "FAIL-CLOSED: only explicit ALLOW rules pass" : "denylist: allow everything except explicit DENY rules" }) }] };
    },
  );

  server.registerTool(
    "constraint_clear",
    {
      title: "Remove a constraint rule",
      description:
        "CONSTRAINTS: remove a constraint rule by id (from constraint_list / constraint_set). Returns removed:true if it existed.",
      inputSchema: {
        id: z.string().describe("Constraint id (CST-XXXX) to remove"),
      },
    },
    async ({ id }) => {
      return { content: [{ type: "text", text: JSON.stringify({ removed: _clearConstraint(id), id }) }] };
    },
  );

  server.registerTool(
    "goal_set",
    {
      title: "Register final deliverables (goals)",
      description:
        "GOALS: register one or more FINAL DELIVERABLES — verifiable results (e.g. 'get RCE', 'read admin PII', 'take over admin'), NOT process steps (recon/scan/analysis/verify are NOT goals). Each goal carries an optional vulnclass (rce/ato/priv-esc/upload/reset/ajax-rest/...) and an optional quantitative condition. goal_status tracks which are met; COMPLETE only when all_met is true.",
      inputSchema: {
        goals: z.array(z.object({ text: z.string(), vulnclass: z.string().optional(), condition: z.string().optional() })).describe("Deliverables to register (text + optional vulnclass + optional quantitative condition)"),
      },
    },
    async ({ goals }) => {
      _setGoals(goals);
      return { content: [{ type: "text", text: JSON.stringify(_goalStatus()) }] };
    },
  );

  server.registerTool(
    "prove_goal",
    {
      title: "Mark a goal met with evidence",
      description:
        "GOALS: mark a goal met, citing the evidence that proved it + a reason. Before proving a goal with a QUANTITATIVE condition, verify the measured value (coverage %, findings count, privilege) actually meets it — never stamp a goal met early. When the last pending goal is proven, the task is complete.",
      inputSchema: {
        id: z.string().describe("Goal id (G-XXX) from goal_status"),
        evidence: z.string().describe("Evidence id / artifact that proved this goal (e.g. finding id, coverage value)"),
        reason: z.string().describe("Why this goal is met"),
      },
    },
    async ({ id, evidence, reason }) => {
      const r = _proveGoal(id, evidence, reason);
      return { content: [{ type: "text", text: JSON.stringify({ ...r, ..._goalStatus() }) }] };
    },
  );

  server.registerTool(
    "goal_status",
    {
      title: "List goals + completion state",
      description:
        "GOALS: return every goal with its status + all_met flag (true when every goal is met — the task's completion signal). Check this before declaring the engagement complete; any pending goal means the work is not done.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_goalStatus()) }] };
    },
  );

  server.registerTool(
    "decompose_goal",
    {
      title: "Decompose a high-level goal into one final deliverable + process plan",
      description:
        "GOALS: register a high-level goal as ONE final deliverable (optionally vulnclass-tagged) and return the decomposition RULES (goal ≠ process step; one result = one goal; never invent goals) plus the six-phase PROCESS plan (ENUMERATION→SURFACE→DISCOVERY→VERIFICATION→ESCALATION→REPORT) as a REFERENCE — the process is the HOW and is NOT registered as goals. To split a goal into MULTIPLE independent deliverables, use goal_set with each deliverable's own vulnclass.",
      inputSchema: {
        goal: z.string().describe("The high-level goal / final deliverable to register"),
        vulnclass: z.string().optional().describe("Optional vuln class (rce/ato/priv-esc/upload/reset/ajax-rest/...)"),
      },
    },
    async ({ goal, vulnclass }) => {
      const r = _decomposeGoal(goal, vulnclass);
      return { content: [{ type: "text", text: JSON.stringify({ ...r, ..._goalStatus() }) }] };
    },
  );

  server.registerTool(
    "goal_tree",
    {
      title: "View the goal hierarchy (parents + sub-goals)",
      description:
        "GOALS: return the goal tree — each top-level goal with its sub-goals and how many of each are met. Use to see progress through a decomposed plan.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_goalTree()) }] };
    },
  );

  server.registerTool(
    "record_fact",
    {
      title: "Record an exploration observation (fact)",
      description:
        "FACTS: record an observation/conclusion that is NOT a vuln (finding_create) and NOT an asset (asset_discovery) — e.g. 'admin panel is behind SSO', 'upload strips .php', 'param id is reflected'. Pass text, confidence (observed = you triggered it; inferred = deduced from a fingerprint/diff — never report inferred as confirmed), optional target, optional parent_ids (facts this derives from), and optional rel (typed edge to the parent: derives_from / yielded_access / escalated_via / pivoted_to / authenticates_to / attempted_on). Use this so negative/neutral observations are written down instead of lost.",
      inputSchema: {
        text: z.string().describe("The observation/conclusion"),
        confidence: z.enum(["observed", "inferred"]).describe("observed (directly triggered) or inferred (deduced, not yet triggered)"),
        target: z.string().optional().describe("Optional host/endpoint/param the fact is about"),
        parent_ids: z.array(z.string()).optional().describe("Optional ids of facts this one derives from"),
        rel: z.enum(["derives_from", "yielded_access", "escalated_via", "pivoted_to", "authenticates_to", "attempted_on"]).optional().describe("Typed relationship to parent(s) — default derives_from"),
      },
    },
    async ({ text, confidence, target, parent_ids, rel }) => {
      const fact = _recordFact({ text, confidence, target, parent_ids, rel });
      return { content: [{ type: "text", text: JSON.stringify(fact) }] };
    },
  );

  server.registerTool(
    "list_facts",
    {
      title: "List all recorded facts",
      description:
        "FACTS: return every recorded observation with its confidence + lineage parent_ids. Use before re-testing a direction — a solid observed fact (or a recorded dead-end) saves re-probing the same thing.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_listFacts()) }] };
    },
  );

  server.registerTool(
    "lineage",
    {
      title: "Trace a fact's lineage (ancestors + descendants)",
      description:
        "FACTS: walk a fact's lineage — its ancestors (the facts it derived from, up the parent chain) and descendants (facts derived from it). Use to understand where a conclusion came from and what it enabled.",
      inputSchema: {
        id: z.string().describe("Fact id (FACT-XXX) to trace"),
      },
    },
    async ({ id }) => {
      return { content: [{ type: "text", text: JSON.stringify(_lineage(id)) }] };
    },
  );

  server.registerTool(
    "surface_add",
    {
      title: "Register a discovered attack-surface item",
      description:
        "COVERAGE: register a discovered surface item (endpoint/param/host/subdomain/route/class) so the coverage tracker can measure progress. Deduped by kind+ref. Pair with surface_verdict (mark terminal verdict) and coverage (the % done). Use every time recon/param_surface/asset_discovery surfaces a new endpoint, param, host, or class.",
      inputSchema: {
        kind: z.enum(["endpoint", "param", "host", "subdomain", "route", "class"]).describe("What kind of surface item"),
        ref: z.string().describe("The endpoint/param/host/etc. (e.g. '/api/users', 'id', 'app.example.com')"),
      },
    },
    async ({ kind, ref }) => {
      const item = _surfaceAdd(kind, ref);
      return { content: [{ type: "text", text: JSON.stringify({ ...item, ..._coverageSummary() }) }] };
    },
  );

  server.registerTool(
    "surface_verdict",
    {
      title: "Mark a terminal verdict on a surface item",
      description:
        "COVERAGE: mark a surface item's terminal verdict — confirmed (a verified finding), dead (tested + disproved/blocked), partial (tested, some shapes remain), or skipped (out of scope / tool blocked). An item stays PENDING until it has a verdict; pending items drag the coverage % down. Accepts the item id (SRF-XXXX) or its ref.",
      inputSchema: {
        id_or_ref: z.string().describe("Surface item id (SRF-XXXX) or its ref"),
        verdict: z.enum(["confirmed", "dead", "partial", "skipped"]).describe("Terminal verdict"),
      },
    },
    async ({ id_or_ref, verdict }) => {
      const r = _surfaceVerdict(id_or_ref, verdict);
      return { content: [{ type: "text", text: JSON.stringify({ ...r, ..._coverageSummary() }) }] };
    },
  );

  server.registerTool(
    "coverage",
    {
      title: "Coverage % of the discovered attack surface",
      description:
        "COVERAGE: return the quantitative progress — total surface items, how many have a terminal verdict, coverage % (terminal/total), pending count, and the breakdown by kind and by verdict. Check this before proving a goal like 'coverage >= 80%'; a goal with a quantitative condition must be checked against this measured pct before prove_goal.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_coverageSummary()) }] };
    },
  );

  server.registerTool(
    "hunting_doctrine",
    {
      title: "High-ROI hunting doctrine (sibling rule, A→B, follow-the-money)",
      description:
        "Return the hunting doctrine — the high-ROI heuristics the agent applies while selecting targets/endpoints/classes: the Sibling Rule (check every sibling endpoint — ~30% of paid IDOR/auth bugs), A→B Signal Method, impact-first, follow-the-money, less-saturated classes, new==unreviewed, two-account IDOR test, PoC escalation, credential-proof, CI/CD + SAML/SSO attack surface, 20-minute rotation, plus the always-rejected kill-list. Use when deciding WHAT to hunt next.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(huntingDoctrine()) }] };
    },
  );

  server.registerTool(
    "resolve_check",
    {
      title: "DNS sinkhole / blocking-page detection (precision guard)",
      description:
        "Detect when a target domain is redirected by the ISP/country to a blocking/sinkhole page (gambling/adult/streaming niches) instead of the real site. Compares the local resolver against public DNS (8.8.8.8/1.1.1.1) and probes the local IP for blocking-page content (.gov / 'Internet Positif' / 'blocked' keywords). If a sinkhole is detected, audit the PUBLIC IP — never the sinkhole. Content is the signal (a different IP set alone is normal for CDN/anycast). Use before live_recon/active_scan on any sensitive-niche domain.",
      inputSchema: {
        host: z.string().describe("Domain to check (e.g. indoav.site or https://target.com)"),
      },
    },
    async ({ host }) => {
      return { content: [{ type: "text", text: JSON.stringify(await resolveCheck(host)) }] };
    },
  );

  server.registerTool(
    "watchlist",
    {
      title: "Known CWE/CVE frequency + payout watchlist (what to hunt next)",
      description:
        "Return the most-reported bug-bounty classes (CWE frequency, ranked) and high-value CVEs, each with payout range + a 'saturated' flag, joined to a Blitz Strike detector pattern for grounding. Use it to decide WHAT to hunt next: prioritize high-frequency, high-payout, NOT-yet-saturated classes (IDOR/missing-authz, SQLi, SSRF, deserialization); skip saturated/low-value classes (XSS/CSRF/open-redirect) unless they chain into account takeover.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(watchlist()) }] };
    },
  );

  server.registerTool(
    "broken_link_scan",
    {
      title: "Broken-link hijacking / expired-domain takeover (live detector)",
      description:
        "Detect expired-domain takeover (broken-link hijacking): crawl the target's outbound references (script/link/img/src + inline JS URLs), then check each referenced hostname's DNS + RDAP registration status. A domain that is unregistered (RDAP 404) or in the drop cycle (pendingDelete/redemptionPeriod) is CLAIMABLE — register it and inherit the trust of every page that still loads it. Distinct from subdomain_takeover (a dangling CNAME); this is a fully-expired registrable domain. Verdict is derived live from DNS + RDAP, never a static list.",
      inputSchema: {
        url: z.string().describe("Target URL (https://target.com) — crawls outbound references"),
      },
    },
    async ({ url }) => {
      return { content: [{ type: "text", text: JSON.stringify(await brokenLinkScan(url)) }] };
    },
  );

  server.registerTool(
    "surface_map",
    {
      title: "Attack-surface → high-value-test map (surface-first targeting)",
      description:
        "Map an attack surface to its highest-value test cases (derived from public target-recon dossiers). Surfaces: image_proxy (SSRF/URL-bypass/XSS), redirect_proxy (open-redirect/SSRF/bypass), edge_cache (IDOR/cache-poisoning), payment_portal (price-manipulation/IDOR/subscription), ai_agent (prompt-injection→SSRF-RCE/deser/stored-XSS), file_service (XSS-via-content/SSRF/upload-RCE), electron_desktop (HTML-injection→BrowserWindow-RCE/IPC), auth_sso (OAuth-redirect/JWT/2FA). Pass a hint to filter, or no arg to list all. SURFACE-FIRST: a large target is won by mapping surfaces to tests, not by spraying payloads.",
      inputSchema: {
        hint: z.string().optional().describe("Surface id/keyword to filter (e.g. 'image_proxy', 'payment', 'ai')"),
      },
    },
    async ({ hint }) => {
      return { content: [{ type: "text", text: JSON.stringify(surfaceMap(hint ?? "")) }] };
    },
  );

  server.registerTool(
    "sync_cve_corpus",
    {
      title: "Refresh the CVE fingerprint corpus from nuclei-templates",
      description:
        "Auto-refresh the CVE watchlist corpus: run `nuclei -update-templates` (best-effort, if nuclei is installed), then reload the corpus directly from the live nuclei-templates `http/cves/**` tree. The CVE corpus is read LIVE from nuclei-templates whenever it is present on disk, so it auto-stays current after a template update; this tool forces a refresh and reports the fresh count + whether the source is live or the bundled snapshot. Call it before a large recon pass to pick up newly-disclosed CVEs.",
      inputSchema: {},
    },
    async () => {
      let update = "skipped (nuclei not found)";
      try {
        execFileSync("nuclei", ["-update-templates"], { timeout: 120000, stdio: "pipe" });
        update = "ok";
      } catch {
        /* nuclei unavailable — still reload from whatever templates exist */
      }
      invalidateCorpusCache();
      const corpus = loadCorpusEntries();
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ nuclei_update: update, source: corpusSourceIsLive() ? "live nuclei-templates" : "bundled snapshot", cve_count: corpus.length }),
          },
        ],
      };
    },
  );

  server.registerTool(
    "cve_chain",
    {
      title: "Safe non-weaponized verify chain for a high-impact CVE",
      description:
        "INTEL: return the curated fingerprint + SAFE non-weaponized verify chain for a high-impact (RCE / unauth) CVE — Log4Shell, Spring4Shell, Citrix Bleed, ProxyShell, Confluence OGNL, F5 BIG-IP, FortiOS, Ivanti ICS, PAN-OS, ScreenConnect, MOVEit, OFBiz, PaperCut, vCenter, Cisco IOS XE. Each entry: fingerprint (how to detect the vulnerable version), verify_chain (read-only proof steps with success_criteria + invariant_check + negative_control), proof_oracle (oob/differential/timing), cvss, access. Use when nuclei has no template for a CVE or you need to confirm it manually — this tells you HOW to prove it safely (read-only, never a shell). Pass no arg to list all chains.",
      inputSchema: {
        cve: z.string().optional().describe("CVE id, name, or product (e.g. 'CVE-2021-44228', 'log4shell', 'confluence')."),
      },
    },
    async ({ cve }) => {
      if (!cve) return { content: [{ type: "text", text: JSON.stringify(_listCveChains()) }] };
      return { content: [{ type: "text", text: JSON.stringify(_cveChain(cve)) }] };
    },
  );

  server.registerTool(
    "app_playbook",
    {
      title: "Live-verified lab-app playbook (named app → verified chain)",
      description:
        "INTEL: return the live-verified playbook for an INTENTIONALLY-VULNERABLE lab app (VAmPI, DVGA, OWASP NodeGoat, DVWA, crAPI, OWASP Juice Shop) — or, given a vuln class (idor/rce/sqli/ssrf/mass_assignment/nosql/jwt/file_upload/info_disclosure), every lab app with that class + its verified chain. Each vuln: endpoint, access, severity, deterministic steps, expected_proof (what MUST be observed), negative_control (how a fixed instance refutes), proof_oracle. Use for (a) benchmarking Blitz against a known answer, (b) mapping a detected class back to a verified chain, (c) auto-PoC from the verified steps. Pass no arg to list all.",
      inputSchema: {
        app: z.string().optional().describe("App id/name (vampi/dvga/nodegoat/dvwa/crapi/juice-shop) or a vuln class (idor/rce/sqli/...)."),
      },
    },
    async ({ app }) => {
      if (!app) return { content: [{ type: "text", text: JSON.stringify(_listAppPlaybooks()) }] };
      return { content: [{ type: "text", text: JSON.stringify(_appPlaybook(app)) }] };
    },
  );

  server.registerTool(
    "domain_playbook",
    {
      title: "Domain playbook (per-domain black-box focus + areas + tool hints)",
      description:
        "INTEL: return the domain playbook for a target domain — aws/azure/gcp, kubernetes/docker/container-platform/container-registry/gitops, ad/entra-id/sso-idp/pki-adcs/hashicorp-vault, github/gitlab/jenkins/ansible/terraform, sql-databases/nosql-databases/messaging-cache/storage/backup, firewall-network/edge-proxy/email-infrastructure/vpn-remote-access/hypervisor/mdm/observability/firmware, wordpress/drupal/joomla/magento/moodle/prestashop/php/flask/springboot/aspnet/nest/ruby/golang/nodejs-express-angular/graphql, mobile/llm/business-platforms/headless-browser. Each entry: layer, description, focus (the assets/services in scope), objective, areas (the ordered attack phases/modules), tools (tool hints). Pass no arg to list all domains by layer; pass a loose term to find the matching domain(s).",
      inputSchema: {
        domain: z.string().optional().describe("Domain id (aws, kubernetes, ad, github, wordpress, …) or a loose term; omit to list all."),
      },
    },
    async ({ domain }) => {
      if (!domain) return { content: [{ type: "text", text: JSON.stringify(_listDomainPlaybooks()) }] };
      return { content: [{ type: "text", text: JSON.stringify(_domainPlaybook(domain)) }] };
    },
  );

  server.registerTool(
    "cve_verify",
    {
      title: "Verify a suggested CVE against the target by running its nuclei template",
      description:
        "Bridge the fingerprint-first gap: take a CVE (from live_recon suggested_cves / watchlist / the nuclei corpus) and CONFIRM it live by running the matching nuclei template against the target. Returns VERIFIED (nuclei matched — with name/severity/matched-at), UNVERIFIED (template ran clean), no_template (no template for that CVE — run nuclei -update-templates), or error (invalid CVE/target or nuclei unavailable). Deterministic + evidence-first: a CVE is only VERIFIED when nuclei actually matches it.",
      inputSchema: {
        cve: z.string().describe("CVE id, e.g. CVE-2024-4577"),
        target: z.string().describe("Target URL, e.g. https://target.com"),
      },
    },
    async ({ cve, target }) => {
      const r = cveVerify(cve, target);
      if (r.status === "verified") {
        recordVerdict({ vector: "cve", outcome: "confirmed", target, severity: r.matched[0]?.severity });
      }
      // Discharge the proof obligation opened for this CVE fingerprint lead:
      // verified (nuclei matched) / refuted (template ran clean) / blocked
      // (no template or tool error — re-run with templates installed).
      const host = (() => {
        try { return new URL(target).hostname; } catch { return target; }
      })();
      const oblStatus = r.status === "verified" ? "verified" : r.status === "unverified" ? "refuted" : "blocked";
      const discharged = _dischargeObligation({
        correlation_id: `cve:${cve.toUpperCase()}@${host}`,
        status: oblStatus,
        note: `cve_verify: ${r.status}`,
      });
      return { content: [{ type: "text", text: JSON.stringify({ ...r, obligation_discharged: (discharged as { discharged?: boolean }).discharged === true, obligation_status: oblStatus }) }] };
    },
  );

  server.registerTool(
    "nuclei_scan",
    {
      title: "Fingerprint-driven full DAST scan via nuclei",
      description:
        "Run the WHOLE relevant nuclei template set against a live target in one command: fingerprint the stack (or use the tech you pass), select the fingerprint-matched CVE templates + (broad mode) tech-tag templates, run nuclei rate-limited (critical/high/medium), and return deduped severity-ranked findings. Findings are HINTS — verify each before reporting. Use this for 'scan this target' automation instead of verifying CVEs one-by-one.",
      inputSchema: {
        target: z.string().describe("Target URL, e.g. https://target.com"),
        tech: z.array(z.string()).optional().describe("Optional tech list (from live_recon) to skip fingerprinting"),
        tags: z.array(z.string()).optional().describe("Optional direct nuclei tags (e.g. ['wordpress','php'])"),
        severity: z.array(z.string()).optional().describe("Severities to run (default critical,high,medium)"),
        broad: z.boolean().optional().describe("Run full tech-tag templates too (default false = CVE templates only)"),
        max: z.number().optional().describe("Max findings to return (default 50)"),
      },
    },
    async (opts) => {
      const r = await nucleiScan(opts);
      for (const f of r.findings) {
        recordVerdict({ vector: "cve", outcome: "confirmed", target: opts.target, severity: f.severity });
      }
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "param_surface",
    {
      title: "Autonomous parameter discovery — extract every testable parameter",
      description:
        "Fetch a target and extract EVERY testable parameter (URL query params, HTML form fields, path-segment identifiers /users/123 + UUIDs, JS-referenced endpoints) — then attach per-class discovery + test hints. Pass a class (xss/sqli/ssrf/idor/lfi/rce/xxe/jwt/open_redirect/prototype_pollution/csti/mass_assignment/header_injection/api_security/file_upload) to filter the specialist hints, or no class to get all 15. Test the discovered params (not just the hinted one) — e.g. an XSS hint about ?category= may hide a vulnerable searchTerm form field.",
      inputSchema: {
        target: z.string().describe("Target URL, e.g. https://target.com"),
        class_: z.string().optional().describe("Vuln class to filter specialist hints (default: all)"),
      },
    },
    async ({ target, class_ }) => {
      return { content: [{ type: "text", text: JSON.stringify(await paramSurface(target, class_)) }] };
    },
  );

  server.registerTool(
    "target_health",
    {
      title: "Circuit breaker — probe target health and auto-pause when unresponsive",
      description:
        "Probe a target (GET with a 10s timeout) and track consecutive failures in a persisted circuit-breaker state. After 5 consecutive timeouts/5xx the circuit OPENS (PAUSE); it auto-closes on the next successful probe. Check this before a big scan and after repeated failures — do NOT keep hammering an unresponsive target.",
      inputSchema: {
        target: z.string().describe("Target URL, e.g. https://target.com"),
        limit: z.number().optional().describe("Consecutive-failure threshold (default 5)"),
      },
    },
    async ({ target, limit }) => {
      return { content: [{ type: "text", text: JSON.stringify(await targetHealth(target, limit ?? 5)) }] };
    },
  );

  server.registerTool(
    "circuit_status",
    {
      title: "List all circuit-breaker states across targets",
      description:
        "Return every tracked target's circuit state (consecutive failures, open/closed) so the agent can see which targets are paused and which are safe to resume.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(circuitStatus()) }] };
    },
  );

  server.registerTool(
    "totp",
    {
      title: "Generate a TOTP/HOTP token (RFC 6238) for 2FA-protected logins",
      description:
        "Deterministic one-time-password generation for authenticated scanning: produce the current TOTP token from a base32 secret (or raw ASCII key) so the agent can fill a 2FA field itself. Returns the token + seconds until it rotates.",
      inputSchema: {
        secret: z.string().describe("TOTP secret (base32 or raw ASCII)"),
        digits: z.number().optional().describe("Token length (default 6)"),
        period: z.number().optional().describe("Time step in seconds (default 30)"),
        algo: z.string().optional().describe("HMAC algorithm sha1/sha256/sha512 (default sha1)"),
        counter: z.number().optional().describe("If set, return HOTP at this counter instead of TOTP"),
      },
    },
    async ({ secret, digits, period, algo, counter }) => {
      const r = counter === undefined ? totp(secret, { digits, period, algo }) : { token: hotpToken(secret, counter, { digits, algo }), algorithm: algo ?? "sha1", digits: digits ?? 6, period: 0, secret_format: "raw" as const, expires_in: 0 };
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "wet_dry",
    {
      title: "WET/DRY traceability — diagnose the raw→parsed pipeline",
      description:
        "Save the RAW output (WET) and PARSED result (DRY) of an LLM enrichment step separately and get a diagnosis of WHERE a bad deliverable broke: WET broken = model/prompt/timeout problem; WET OK but DRY broken = parser problem; both OK but report bad = template problem. Use when a PoC/report comes out under-enriched.",
      inputSchema: {
        type: z.string().describe("Step name (e.g. poc_enrichment, report_generation)"),
        wet: z.string().describe("Raw LLM/tool output"),
        dry: z.string().describe("Parsed result (empty if parsing failed)"),
        dry_ok: z.boolean().optional().describe("Whether the parse succeeded (default true)"),
      },
    },
    async ({ type, wet, dry, dry_ok }) => {
      return { content: [{ type: "text", text: JSON.stringify(wetDryTrace(type, wet, dry, dry_ok ?? true)) }] };
    },
  );

  server.registerTool(
    "asset_discovery",
    {
      title: "Full passive asset discovery — subdomains, IPs, ports",
      description:
        "Enumerate every host under a domain: certificate-transparency subdomains (crt.sh) + common-prefix DNS brute + best-effort A-record resolution + optional port scan of the main host. Returns a clean asset map so the agent knows the full attack surface before choosing where to strike.",
      inputSchema: {
        domain: z.string().describe("Target domain, e.g. example.com"),
        include_ports: z.boolean().optional().describe("Also scan common ports on the main host (default false)"),
      },
    },
    async ({ domain, include_ports }) => {
      return { content: [{ type: "text", text: JSON.stringify(await assetDiscovery(domain, include_ports ?? false)) }] };
    },
  );

  server.registerTool(
    "screenshot",
    {
      title: "Capture a page screenshot for vision-based proof",
      description:
        "Capture a headless-browser screenshot of a URL and save it to a file (default ~/.blitzstrike/shot-<ts>.png). The agent then inspects the image with a vision model (a rendered XSS alert, an IDOR data leak, a working login) as extra evidence on top of the marker + control.",
      inputSchema: {
        url: z.string().describe("URL to screenshot"),
        path: z.string().optional().describe("Output path (default ~/.blitzstrike/shot-<ts>.png)"),
      },
    },
    async ({ url, path }) => {
      return { content: [{ type: "text", text: JSON.stringify(await screenshot(url, path)) }] };
    },
  );

  server.registerTool(
    "auth_login",
    {
      title: "Authenticated session — HTTP form login → session cookie/token",
      description:
        "POST credentials to a login endpoint and extract the resulting session cookie (Set-Cookie) + any access/refresh/JWT token, returning a reusable session context for authenticated scanning (sibling_scan token_a, nuclei_scan headers, etc.). Optional totp field for 2FA. For JS-heavy login flows use browser_agent (navigate/type/click/get_cookie).",
      inputSchema: {
        login_url: z.string().describe("Login endpoint URL"),
        username: z.string().describe("Username/email"),
        password: z.string().describe("Password"),
        user_field: z.string().optional().describe("Username form field name (default username)"),
        pass_field: z.string().optional().describe("Password form field name (default password)"),
        extra: z.record(z.string(), z.string()).optional().describe("Extra form fields (CSRF token, etc.)"),
        totp: z.string().optional().describe("TOTP code for 2FA (generate with totp)"),
        totp_field: z.string().optional().describe("2FA field name (default code)"),
      },
    },
    async ({ login_url, username, password, user_field, pass_field, extra, totp, totp_field }) => {
      return { content: [{ type: "text", text: JSON.stringify(await authLogin(login_url, username, password, { user_field, pass_field, extra, totp, totp_field })) }] };
    },
  );

  server.registerTool(
    "jwt_forge",
    {
      title: "Forge JWT confusion tokens and verify which is accepted live",
      description:
        "Turn a captured JWT into forged attack tokens (alg:none, HS256 with empty key, HS256 with the public key = RS256→HS256 key confusion, plus kid/jku/x5u hints) and — when an endpoint is given — send each one to prove which is ACCEPTED (status < 400). A JWT hit is report-ready only when a forged token is accepted, never from header analysis alone.",
      inputSchema: {
        token: z.string().describe("The captured JWT (header.payload.signature)"),
        endpoint: z.string().optional().describe("URL to verify the forged token against"),
        method: z.string().optional().describe("HTTP method for verification (default GET)"),
        header: z.string().optional().describe("Header that carries the token (default Authorization)"),
        token_prefix: z.string().optional().describe("Token prefix, e.g. 'Bearer ' (default)"),
        public_key: z.string().optional().describe("Public key (PEM) to sign HS256 with for the key-confusion attack"),
      },
    },
    async (opts) => {
      const r = await jwtForge(opts);
      if (r.status === "ok" && r.forged.some((f) => f.accepted)) {
        recordVerdict({ vector: "jwt_alg_confusion", outcome: "confirmed", target: opts.endpoint });
      }
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "proto_pollution_probe",
    {
      title: "Probe for prototype pollution with a reflection canary",
      description:
        "Send deterministic JSON prototype-pollution payloads (__proto__ / constructor.prototype) to a target and check for a reflected canary. VERIFIED only when the canary is reflected back in the response — never from a 'payload accepted' guess. Common on Node.js/Express JSON-parsing endpoints.",
      inputSchema: {
        target: z.string().describe("Base URL, e.g. https://target.com"),
        endpoint: z.string().optional().describe("Endpoint path or full URL (default '/')"),
        method: z.string().optional().describe("HTTP method (default POST)"),
        param: z.string().optional().describe("JSON key to nest the poison under (default 'data')"),
      },
    },
    async (opts) => {
      const r = await protoPollutionProbe(opts);
      if (r.status === "verified") {
        recordVerdict({ vector: "prototype_pollution", outcome: "confirmed", target: opts.target });
      }
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "smuggling_test",
    {
      title: "Detect HTTP request-smuggling (CL.TE / TE.CL) desync live",
      description:
        "Send CL.TE and TE.CL probes over a single raw connection and compare the follow-up request's status against a clean baseline. Flags a desync only when the follow-up response diverges (the smuggled prefix corrupted the next request → 4xx/5xx). A signal is a HINT to verify with the full smuggled-request chain, not a report-ready finding on its own.",
      inputSchema: {
        target: z.string().describe("Target URL, e.g. https://target.com"),
      },
    },
    async ({ target }) => {
      const r = await smugglingTest(target);
      if (r.status === "desync") {
        recordVerdict({ vector: "http_request_smuggling", outcome: "confirmed", target });
      }
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "auto_poc",
    {
      title: "Auto-PoC — generate a copy-paste-ready reproduction recipe",
      description:
        "Turn a finding into a concrete reproduction recipe (the 'reproducible' gate question made executable). Given a vuln class + target + endpoint + param, emit the exact request (with a MARKER), a NEGATIVE CONTROL, and the expected differential that PROVES the bug — plus a Patchstack-style title, derived severity, and the fix. Covers sql_injection, missing_authz/idor, ssrf, xss, ssti, command_injection, file_upload, mass_assignment, jwt_alg_confusion, crlf, open_redirect, xxe, prototype_pollution, deserialization, hardcoded_secret, cache_deception, cors_misconfiguration, subdomain_takeover. Pass type='list' to enumerate supported classes.",
      inputSchema: {
        type: z.string().describe("Vuln class (sql_injection, idor, ssrf, xss, …) or 'list'"),
        base_url: z.string().optional().describe("Target base URL (https://target.com)"),
        endpoint: z.string().optional().describe("Vulnerable endpoint (e.g. /api/user/123)"),
        param: z.string().optional().describe("Vulnerable parameter name"),
        method: z.string().optional().describe("HTTP method (default GET)"),
        token: z.string().optional().describe("Bearer token for authenticated reproduction"),
        victim_id: z.string().optional().describe("Victim object id (for IDOR)"),
        canary: z.string().optional().describe("OOB canary URL (for SSRF)"),
      },
    },
    async ({ type, base_url, endpoint, param, method, token, victim_id, canary }) => {
      if (type === "list") return { content: [{ type: "text", text: JSON.stringify({ supported: listPocTypes() }) }] };
      return { content: [{ type: "text", text: JSON.stringify(autoPoc({ type, base_url: base_url ?? "https://target.com", endpoint: endpoint ?? "/", param, method, token, victim_id, canary })) }] };
    },
  );

  server.registerTool(
    "sibling_scan",
    {
      title: "Sibling Rule Engine — deterministic live logic-bug prober",
      description:
        "LIVE (black-box): deterministic logic-bug prober that closes the gap static detectors can't cover (IDOR / broken authz / mass assignment / rate limit). From a base endpoint it (1) enumerates sibling paths (/export /delete /share /{id} /list /settings …), (2) differential-tests IDOR — the victim's object fetched with the ATTACKER's token (A's token + B's id returning 200 = IDOR proven), (3) probes each sibling with NO token for missing auth, (4) injects role/admin fields on POST/PUT for mass assignment, and (5) fires 15 rapid requests to check rate limiting. Every hit is a DIFFERENTIAL (status + body), never a guess; hits-only output. Provide base_url, endpoint, and (for IDOR) the attacker + victim tokens + the victim's object id.",
      inputSchema: {
        base_url: z.string().describe("Target base URL (e.g. https://target.com)"),
        endpoint: z.string().describe("Authenticated endpoint to expand (e.g. /api/user/123/orders)"),
        token_a: z.string().optional().describe("Attacker's bearer token (for IDOR + mass assignment + rate limit)"),
        token_b: z.string().optional().describe("Victim's bearer token (baseline for IDOR differential)"),
        object_id_b: z.string().optional().describe("Victim's object id (defaults to the id extracted from endpoint)"),
        methods: z.string().optional().describe("JSON array of methods to test (default [\"GET\"])"),
        max_siblings: z.number().optional().describe("Max sibling endpoints to enumerate (default 60)"),
      },
    },
    async ({ base_url, endpoint, token_a, token_b, object_id_b, methods, max_siblings }) => {
      let m: string[] | undefined;
      try { m = methods ? JSON.parse(methods) : undefined; } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid methods JSON" }) }] }; }
      return { content: [{ type: "text", text: JSON.stringify(await siblingScan({ baseUrl: base_url, endpoint, tokenA: token_a, tokenB: token_b, objectIdB: object_id_b, methods: m, maxSiblings: max_siblings })) }] };
    },
  );

  server.registerTool(
    "param_precedence",
    {
      title: "Duplicate parameter precedence fuzzer (WAF-bypass oracle)",
      description:
        "LIVE (black-box): determine how the app resolves duplicate parameters + alternate delimiters (; , %26 %3b | [] %00 + #). Reveals the WAF-bypass vector — if the WAF validates one value and the app binds another, inject via the disagreement. Deterministic: baseline A/B + differential per variant.",
      inputSchema: {
        base_url: z.string().describe("Target base URL"),
        param: z.string().describe("Parameter name (e.g. id)"),
        value_a: z.string().describe("First value (e.g. 1)"),
        value_b: z.string().describe("Second value (e.g. 2)"),
      },
    },
    async ({ base_url, param, value_a, value_b }) => {
      return { content: [{ type: "text", text: JSON.stringify(await paramPrecedenceScan(base_url, param, value_a, value_b)) }] };
    },
  );

  server.registerTool(
    "race_test",
    {
      title: "Race condition / TOCTOU tester (concurrency oracle)",
      description:
        "LIVE (black-box): detect TOCTOU race conditions + idempotency violations — fire a sanity request, then a CONCURRENT BURST of N identical requests, and count how many succeed. If more than expected_max succeed, the operation is not atomic under concurrency (double-spend, duplicate orders, discount abuse, mass action). Deterministic: success is a caller-supplied regex.",
      inputSchema: {
        url: z.string().describe("Full request URL"),
        method: z.string().optional().describe("HTTP method (default POST)"),
        body: z.string().optional().describe("Request body"),
        success_pattern: z.string().describe("Regex that matches a 'success' response (the committed side effect)"),
        concurrent: z.number().optional().describe("Number of concurrent requests (default 10)"),
        expected_max: z.number().optional().describe("Max expected successes (default 1)"),
      },
    },
    async ({ url, method, body, success_pattern, concurrent, expected_max }) => {
      return { content: [{ type: "text", text: JSON.stringify(await raceTest({ url, method, body, success_pattern, concurrent, expected_max })) }] };
    },
  );

  server.registerTool(
    "jwt_analyze",
    {
      title: "JWT forgeability analyzer (identity token oracle)",
      description:
        "Parse a JWT and enumerate its forge vectors DETERMINISTICALLY — alg:none, missing signature, RS256→HS256 key confusion, kid/jku header injection, weak HS secret (brute-forced against a wordlist), missing expiry, sensitive claims. Returns a forgeable verdict + PoC hints. Confirmation is a forge-and-replay against the live verifier, not this hint.",
      inputSchema: {
        token: z.string().describe("The JWT (eyJ...) to analyze"),
        wordlist: z.string().optional().describe("JSON array of candidate HS secrets to brute-force"),
      },
    },
    async ({ token, wordlist }) => {
      let wl: string[] | undefined;
      try { wl = wordlist ? JSON.parse(wordlist) : undefined; } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid wordlist JSON" }) }] }; }
      return { content: [{ type: "text", text: JSON.stringify(analyzeJwt(token, { wordlist: wl })) }] };
    },
  );

  server.registerTool(
    "payload_lookup",
    {
      title: "Look up exploit payloads",
      description: "INTEL: find a payload collection (66 categories from PayloadsAllTheThings).",
      inputSchema: {
        topic: z.string().describe("Payload topic (xss, sqli, ssrf, command-injection, jwt, ...)"),
      },
    },
    async ({ topic }) => {
      return { content: [{ type: "text", text: JSON.stringify(_payloadLookup(topic)) }] };
    },
  );

  server.registerTool(
    "bypass_lookup",
    {
      title: "Look up bypass techniques",
      description:
        "INTEL: return bypass techniques for a defense that is blocking a probe. Pass a defense/context (waf, firewall, filter, sanitizer, blacklist, 403/401, auth, captcha, rate limit) and get concrete techniques (encoding, case, comment insertion, chunked, null byte, double-encoding, verb tampering, header spoofing, ...) with examples. Use it when a strike_verify probe is blocked instead of giving up.",
      inputSchema: {
        defense: z.string().optional().describe("Defense/context to bypass: waf, filter, sanitizer, blacklist, 403/401/auth, captcha, rate limit. Omit to list all categories."),
      },
    },
    async ({ defense }) => {
      return { content: [{ type: "text", text: JSON.stringify(_bypassLookup(defense)) }] };
    },
  );

  server.registerTool(
    "chain_links",
    {
      title: "Chain-to-chain composition",
      description:
        "INTEL: return how escalation chains compose — which chain naturally follows another (e.g. SSRF->cloud-metadata then default-creds->internal-pivot via stolen IAM). Use it after confirming a chain to see what a complex bug chains into next, instead of stopping at one chain.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_chainLinks()) }] };
    },
  );

  server.registerTool(
    "retry_guidance",
    {
      title: "Failure recovery guidance",
      description:
        "INTEL: return structured recovery actions for a failure mode instead of giving up. Pass a signal (empty output, blocked, sanitized, subagent failed, model failed/rate-limit, unconfirmed, low severity) and get concrete next actions (reload-mcp, escalate detector, bypass_lookup, challenge sanitizer, re-delegate, fall back model, chain_links).",
      inputSchema: {
        signal: z.string().optional().describe("Failure signal: empty output / blocked / sanitized / subagent failed / model failed / unconfirmed / low severity. Omit to list all modes."),
      },
    },
    async ({ signal }) => {
      return { content: [{ type: "text", text: JSON.stringify(_retryGuidance(signal)) }] };
    },
  );

  server.registerTool(
    "orchestration",
    {
      title: "Orchestration framework",
      description:
        "INTEL: return the orchestration framework — the engagement lifecycle (scope→recon→analyze→deep→verify→report, each with entry/exit criteria), the sub-agent team (roles + tools + returns), the handoff contract, and the termination criteria. Load this at engagement start; pass a phase/role id (scope, recon, analyze, deep, verify, report, or team/handoff/termination) to focus.",
      inputSchema: {
        part: z.string().optional().describe("Optional focus: lifecycle / team / handoff / termination, or a phase id (scope, recon, analyze, deep, verify, report) or role id (recon, taint, deep, verify)."),
      },
    },
    async ({ part }) => {
      return { content: [{ type: "text", text: JSON.stringify(_orchestration(part)) }] };
    },
  );

  server.registerTool(
    "model_fallback",
    {
      title: "Model/sub-agent failure recovery",
      description:
        "ORCHESTRATION: classify a model or sub-agent failure and decide the recovery. Pass the error text (rate limit / 429 / quota / context length / timeout / 500 / auth / connection / unavailable / aborted) and get the error class, whether it is retryable, whether to back off, the per-class action (retry+backoff vs fall back vs shrink scope vs fix credentials vs abort), the fallback chain, and the backoff schedule.",
      inputSchema: {
        signal: z.string().optional().describe("The error text or signal. Omit to list all error classes + the fallback chain."),
      },
    },
    async ({ signal }) => {
      return { content: [{ type: "text", text: JSON.stringify(_modelFallback(signal)) }] };
    },
  );

  server.registerTool(
    "doctrine_map",
    {
      title: "Interconnected doctrine map",
      description:
        "ORCHESTRATION: return the interconnected doctrine map — each phase (scope→recon→analyze→deep→verify→report) with its skill, OWASP WSTG category, tools, and data; plus the cross-cutting moments (blocked→bypass_lookup, finding→list_chains/chain_links, probe→payload_lookup, failed→model_fallback/retry_guidance, done→engagement_status). Load to see how the pieces link.",
      inputSchema: {
        part: z.string().optional().describe("Optional focus: a phase id (scope, recon, analyze, deep, verify, report) or 'cross_cutting'."),
      },
    },
    async ({ part }) => {
      return { content: [{ type: "text", text: JSON.stringify(_doctrineMap(part)) }] };
    },
  );

  server.registerTool(
    "wstg_map",
    {
      title: "OWASP WSTG -> Blitz coverage map",
      description:
        "INTEL: map an OWASP WSTG category (WSTG-INFO, WSTG-INPV, WSTG-BUSL, WSTG-CLNT, WSTG-APIT, ...) to the Blitz Strike skill, phase, tools, and data that covers it, including the high-value advanced tests where Blitz has a specific deterministic capability. Use to ground the engagement in the official framework.",
      inputSchema: {
        category: z.string().optional().describe("Optional WSTG category id (e.g. WSTG-INPV) or name (e.g. 'Input Validation')."),
      },
    },
    async ({ category }) => {
      return { content: [{ type: "text", text: JSON.stringify(_wstgMap(category)) }] };
    },
  );

  server.registerTool(
    "technique_lookup",
    {
      title: "Detailed bug-hunting technique base",
      description:
        "INTEL: return the DETAILED methodology + tricks for one vulnerability class (56 classes: ssrf, request smuggling, cache poisoning, race conditions, ssti, deserialization, prototype pollution, mass assignment, sql/nosql injection, xss, cors, csrf, jwt, oauth, host header, open redirect, subdomain takeover, broken link hijacking, dns rebinding, padding oracle, idor, graphql, websocket, file upload, path traversal/LFI, command injection, xxe, crlf, ldap, xpath, xslt, ssi, xssi, email, formula/CSV, orm, rsql, unicode, dangling markup, account takeover, 2fa bypass, rate-limit, password reset, captcha, registration, payment bypass, timing, uuid, reverse tabnabbing, iframe traps, cookies, postMessage, ...). Each returns summary, objectives, how_to_test steps, concrete techniques, and verify (marker + negative control). Load before testing a class to hunt it in detail.",
      inputSchema: {
        cls: z.string().optional().describe("Optional class id or name (e.g. 'ssrf', 'request smuggling', 'ssti')."),
      },
    },
    async ({ cls }) => {
      return { content: [{ type: "text", text: JSON.stringify(_techniqueLookup(cls)) }] };
    },
  );

  server.registerTool(
    "ab_signal",
    {
      title: "Finding → next-action knowledge base",
      description:
        "INTEL: return the deterministic finding→next-action entry for a vuln class (sqli/xss/ssrf/idor/ssti/rce/path_traversal/xxe/deserialization/csrf/jwt/open_redirect/auth_bypass/proto_pollution/nosql/crlf/file_upload): how to CONFIRM it (proof_oracle = differential/timing/oob + test_vectors + negative_control), what to suppress (negative_keywords), what to try NEXT (followup), what it CHAINS into (chain_with), and when to STOP (kill_conditions). Use right after you suspect or confirm a finding of that class — instead of reasoning 'what next' from scratch, one lookup gives confirm → chain → stop. Pass no arg to list all classes.",
      inputSchema: {
        cls: z.string().optional().describe("Vuln class id or keyword (e.g. 'sqli', 'xss', 'idor', 'command injection')."),
      },
    },
    async ({ cls }) => {
      if (!cls) return { content: [{ type: "text", text: JSON.stringify(_listAbSignalClasses()) }] };
      return { content: [{ type: "text", text: JSON.stringify(_abSignal(cls)) }] };
    },
  );

  server.registerTool(
    "framework_tricks",
    {
      title: "Framework-specific exploitation tricks",
      description:
        "INTEL: return framework-specific exploitation knowledge for a framework (Laravel, Django, Flask, Node/Express, Next.js, Vue, Angular, WordPress, Joomla, Spring, JSP, Python, Go, Ruby/Rails, Perl, GraphQL) — detection signals, known vulns/CVEs, and concrete attack tricks. Use after detect_framework to hunt that framework's specific weaknesses.",
      inputSchema: {
        framework: z.string().optional().describe("Optional framework name (e.g. 'laravel', 'django', 'wordpress')."),
      },
    },
    async ({ framework }) => {
      return { content: [{ type: "text", text: JSON.stringify(_frameworkTricks(framework)) }] };
    },
  );

  server.registerTool(
    "resource_lookup",
    {
      title: "Curated security resource index (all domains)",
      description:
        "INTEL: return the FULL curated security resource index (78 entries, 44 domains — every entry from the community Awesome-Hacking meta-list: web, api, pentest, recon, payload, cve, privesc, source, fuzzing, llm, framework, osint, rev, cracking, forensics, malware, ir, intel, cicd, devsecops, defense, knowledge, labs, ctf, mobile, iot, ics, vehicle, drone, cellular, rtc, mainframe, rf, physical, social, web3, ...). Each has name, URL, description, and use_when. Search by category or keyword to find the best domain-specific tools/knowledge for ANY target.",
      inputSchema: {
        category: z.string().optional().describe("Optional category id or keyword (e.g. 'web', 'payload', 'recon', 'privesc')."),
      },
    },
    async ({ category }) => {
      return { content: [{ type: "text", text: JSON.stringify(_resourceLookup(category)) }] };
    },
  );

  server.registerTool(
    "taxonomy",
    {
      title: "OWASP Top 10 / API Top 10 / CWE / ASVS taxonomy",
      description:
        "INTEL: return standard taxonomy for grounding + professional reporting. taxonomy(web) = OWASP Top 10 (2021); taxonomy(api) = OWASP API Security Top 10 (2023); taxonomy(cwe, query) = CWE ID for a technique class; taxonomy(asvs) = ASVS verification chapters. Each maps to Blitz Strike coverage. Use to map findings to standard IDs (A01, API1, CWE-79, V4, ...).",
      inputSchema: {
        kind: z.string().optional().describe("'web' (OWASP Top 10), 'api' (API Top 10), 'cwe' (CWE mapping), or 'asvs' (ASVS chapters)."),
        query: z.string().optional().describe("Optional query: a technique class id (for cwe) or a risk/chapter id (for web/api/asvs)."),
      },
    },
    async ({ kind, query }) => {
      return { content: [{ type: "text", text: JSON.stringify(_taxonomy(kind, query)) }] };
    },
  );

  server.registerTool(
    "engagement_start",
    {
      title: "Start an engagement",
      description:
        "ORCHESTRATION: open an engagement and track its state. Call at the start of a full audit so subsequent engagement_phase / engagement_track / engagement_status calls have a state to update. The LLM is the brain; this is the deterministic bookkeeping hand.",
      inputSchema: {
        target: z.string().describe("The target (source path or live URL)."),
        kind: z.enum(["source", "live"]).optional().describe("source path or live URL. Defaults to source."),
        campaign_kind: z.enum(["full", "retest", "short"]).optional().describe("Coverage kind for the exposure rating: full (default) / retest (not rated) / short (limited test)."),
      },
    },
    async ({ target, kind, campaign_kind }) => {
      const state = _startEngagement(target, kind);
      // Server-recorded coverage signals start with the engagement: duration,
      // tool calls, agents/assets and the launch restrictions are measured here
      // (exposure_score is gated on them; they are never reconstructed later).
      const coverage = _startCampaign({ target, kind: campaign_kind ?? "full" });
      // A new engagement restarts the budget clock/counters and the action journal.
      _resetBudget();
      _journalReset();
      return { content: [{ type: "text", text: JSON.stringify({ ...state, coverage_signals: coverage, budget: _budgetStatus() }) }] };
    },
  );

  server.registerTool(
    "engagement_phase",
    {
      title: "Advance the engagement phase",
      description:
        "ORCHESTRATION: move the engagement to the next lifecycle phase (scope, recon, analyze, deep, verify, report). The phase tracks where the audit is; engagement_status uses it for the termination check.",
      inputSchema: {
        phase: z.string().describe("One of: scope, recon, analyze, deep, verify, report."),
      },
    },
    async ({ phase }) => {
      return { content: [{ type: "text", text: JSON.stringify(_setPhase(phase)) }] };
    },
  );

  server.registerTool(
    "engagement_track",
    {
      title: "Track a hypothesis",
      description:
        "ORCHESTRATION: record a hypothesis (a candidate finding keyed by its sink) with its status — pending, confirmed, or rejected. engagement_status derives the termination check from these; an untracked hypothesis is one the LLM has to remember, which is exactly what this avoids.",
      inputSchema: {
        sink: z.string().describe("The sink / candidate identifier (e.g. 'POST /upload -> eval()')."),
        status: z.enum(["pending", "confirmed", "rejected"]).optional().describe("Defaults to pending."),
      },
    },
    async ({ sink, status }) => {
      const tracked = _trackHypothesis(sink, status);
      // PROOF-OBLIGATION: a pending hypothesis is an OPEN debt that must be
      // discharged (verified/refuted/blocked) before the engagement is complete.
      if ((status ?? "pending") === "pending") {
        createObligation({ claim: sink, correlation_id: String((tracked as { id?: string })?.id ?? "") });
      }
      return { content: [{ type: "text", text: JSON.stringify(tracked) }] };
    },
  );

  server.registerTool(
    "next_obligation",
    {
      title: "Get the next open proof obligation",
      description:
        "PROOF-OBLIGATION (single-decision loop): return the top OPEN hypothesis that still needs verification + the exact deterministic test to discharge it. The LLM asks, executes that one test, then calls discharge_obligation. Never plan from scratch — the ledger is the single source of truth for what work remains.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_nextObligation()) }] };
    },
  );

  server.registerTool(
    "discharge_obligation",
    {
      title: "Discharge a proof obligation",
      description:
        "PROOF-OBLIGATION: mark an open obligation as verified (evidence-backed), refuted (false positive), or blocked. Pass the obligation id (from next_obligation) OR a correlation_id. verified means you ran strike_verify and the marker reflected + negative control inert. When the last obligation is discharged the engagement is COMPLETE.",
      inputSchema: {
        id: z.string().optional().describe("Obligation id (from next_obligation / obligations)"),
        correlation_id: z.string().optional().describe("Correlation id (a finding/hypothesis id)"),
        status: z.enum(["verified", "refuted", "blocked"]).describe("Outcome of the verification"),
        note: z.string().optional().describe("Short note (e.g. evidence reference)"),
      },
    },
    async ({ id, correlation_id, status, note }) => {
      return { content: [{ type: "text", text: JSON.stringify(_dischargeObligation({ id, correlation_id, status, note })) }] };
    },
  );

  server.registerTool(
    "obligations",
    {
      title: "List all proof obligations",
      description:
        "PROOF-OBLIGATION: list the obligation ledger — open/verified/refuted/blocked counts + the open obligations. The `complete` flag is the deterministic gate: an engagement is NOT complete while open > 0.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_listObligations()) }] };
    },
  );

  server.registerTool(
    "engagement_status",
    {
      title: "Engagement status + termination check",
      description:
        "ORCHESTRATION: return the current engagement state — phase, hypotheses, counts — and a deterministic termination check (done or the exact unmet criteria). Call this instead of asking yourself 'am I done?'. Also drives blitz_status-style progress.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_engagementStatus()) }] };
    },
  );

  server.registerTool(
    "coverage_signals",
    {
      title: "Coverage signals — server-recorded engagement activity",
      description:
        "COVERAGE: read (or feed) the SERVER-RECORDED coverage signals the exposure score is gated on — campaign kind (full/retest/short), server clock (started/finalized/measured duration), tool calls counted by the server, agents/assets registered, launch restrictions, and a finalize digest. These are measured, never reconstructed from findings: duration runs from engagement_start, every tool call is counted automatically, finalize happens when generate_report builds the report. Actions: status (default), start, note (agent/asset), restrictions (severity_filter/exclude/noise), finalize, reset. Returns the signals + the coverage-floor check.",
      inputSchema: {
        action: z.enum(["status", "start", "note", "restrictions", "finalize", "reset"]).optional().describe("status (default) / start / note / restrictions / finalize / reset"),
        target: z.string().optional().describe("Target (start)"),
        kind: z.enum(["full", "retest", "short"]).optional().describe("Campaign kind (start): full (default) / retest (not rated) / short (limited test)"),
        agent: z.string().optional().describe("Agent/sub-agent name dispatched (note)"),
        asset: z.string().optional().describe("Asset discovered/registered, e.g. host or endpoint (note)"),
        severity_filter: z.string().optional().describe("Severity filter applied at launch (restrictions) — anything below critical means NOT rated"),
        exclude: z.number().int().optional().describe("Number of attack classes excluded at launch (restrictions)"),
        noise: z.string().optional().describe("Noise level at launch (restrictions) — 'stealth' means limited test"),
      },
    },
    async ({ action, target, kind, agent, asset, severity_filter, exclude, noise }) => {
      const act = action ?? "status";
      let error: string | undefined;
      if (act === "start") {
        if (!target) error = "target is required for action=start";
        else _startCampaign({ target, kind });
      } else if (act === "note") {
        if (agent) _noteAgent(agent);
        if (asset) _noteAsset(asset);
      } else if (act === "restrictions") {
        const patch: { severity?: string; exclude?: number; noise?: string } = {};
        if (severity_filter !== undefined) patch.severity = severity_filter;
        if (exclude !== undefined) patch.exclude = exclude;
        if (noise !== undefined) patch.noise = noise;
        _setLaunchRestrictions(patch);
      } else if (act === "finalize") {
        _finalizeCampaign();
      } else if (act === "reset") {
        _resetCoverage();
      }
      const signals = _getCoverageSignals();
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ...(error ? { error } : {}),
            action: act,
            signals,
            floors: _coverageFloorCheck(signals),
            digest_ok: signals ? _verifyCoverageDigest(signals) : null,
            budget: _budgetStatus(),
            journal: _journalStatus(),
            note: "Server-recorded: duration starts at engagement_start, tool calls are counted by the instrumented MCP server, finalize happens in generate_report. Feed the agents/assets you dispatched with action=note so the coverage floor can be met.",
          }),
        }],
      };
    },
  );

  server.registerTool(
    "tool_search",
    {
      title: "Tool search — compact catalog of this server's own tools",
      description:
        "CATALOG: search the tools this server exposes (BM25 + synonyms + trigram) and get a compact signature per hit — name(args)->... with a risk tag (read_only / active / state_changing) and a one-line summary, so you can pick the right tool without reading every long description. Pass '*' to list every signature. Follow with tool_help(name) for the full description + parameter docs.",
      inputSchema: {
        query: z.string().describe("What you want to do ('sql injection verify', 'report', 'wordpress playbook') or '*' to list all signatures"),
        k: z.number().int().min(1).max(50).optional().describe("Max matches (default 8)"),
      },
    },
    async ({ query, k }) => {
      return { content: [{ type: "text", text: JSON.stringify(_toolSearch(query, k ?? 8)) }] };
    },
  );

  server.registerTool(
    "tool_help",
    {
      title: "Tool help — full description + parameter docs for one tool",
      description:
        "CATALOG: return the full description, compact signature, action class + risk, and per-parameter docs for ONE tool by name (use tool_search to find the name). Long descriptions live here in compact mode (BLITZ_COMPACT_TOOLS=1).",
      inputSchema: {
        name: z.string().describe("Exact tool name (e.g. exposure_score)"),
      },
    },
    async ({ name }) => {
      return { content: [{ type: "text", text: JSON.stringify(_toolHelp(name)) }] };
    },
  );

  server.registerTool(
    "budget",
    {
      title: "Engagement budget — hard caps on tool calls / wall clock / result size",
      description:
        "BUDGET: read or set the engagement budget the server enforces: max_tool_calls (meta helpers are exempt), max_wallclock_sec (measured from engagement_start), max_result_chars (a single tool result above this is refused). 0 = unlimited. Defaults: BLITZ_BUDGET_TOOL_CALLS / BLITZ_BUDGET_WALLCLOCK_SEC / BLITZ_BUDGET_RESULT_CHARS. Actions: status (default) / set / reset. Over-limit calls are blocked with {blocked:true, code:'BUDGET_EXCEEDED'} BEFORE the handler runs.",
      inputSchema: {
        action: z.enum(["status", "set", "reset"]).optional().describe("status (default) / set / reset"),
        max_tool_calls: z.number().int().min(0).optional().describe("Max non-exempt tool calls for this engagement (0 = unlimited)"),
        max_wallclock_sec: z.number().int().min(0).optional().describe("Max seconds since engagement_start (0 = unlimited)"),
        max_result_chars: z.number().int().min(0).optional().describe("Max chars a single tool result may have (0 = unlimited)"),
      },
    },
    async ({ action, max_tool_calls, max_wallclock_sec, max_result_chars }) => {
      const act = action ?? "status";
      if (act === "reset") _resetBudget();
      else if (act === "set") _setBudget({ max_tool_calls, max_wallclock_sec, max_result_chars });
      return { content: [{ type: "text", text: JSON.stringify({ action: act, budget: _budgetStatus() }) }] };
    },
  );

  server.registerTool(
    "journal",
    {
      title: "Action journal — 'do not double-tap' record for state-changing tools",
      description:
        "JOURNAL: read or clear the action journal that gates state-changing tools (exploit / write / credential_use …). An identical call (same tool + same args) inside the window (BLITZ_JOURNAL_TTL_SEC, default 120s) is blocked with DUPLICATE_ACTION — or ACTION_OUTCOME_UNKNOWN when a timeout left the outcome uncertain — BEFORE the handler runs. Actions: status (default) / list / clear (pass key for one entry, omit for all) — clear is the deliberate retry path. Disable with BLITZ_JOURNAL=0.",
      inputSchema: {
        action: z.enum(["status", "list", "clear"]).optional().describe("status (default) / list / clear"),
        key: z.string().optional().describe("Journal key to clear (omit to clear everything)"),
        limit: z.number().int().min(1).max(200).optional().describe("Max entries for action=list (default 50)"),
      },
    },
    async ({ action, key, limit }) => {
      const act = action ?? "status";
      if (act === "clear") {
        const cleared = _journalClear(key);
        return { content: [{ type: "text", text: JSON.stringify({ action: act, ...cleared, status: _journalStatus() }) }] };
      }
      if (act === "list") {
        return { content: [{ type: "text", text: JSON.stringify({ action: act, entries: _journalList(limit ?? 50) }) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify({ action: act, status: _journalStatus() }) }] };
    },
  );

  server.registerTool(
    "audit_verify",
    {
      title: "Audit log integrity — verify the hash chain",
      description:
        "AUDIT: verify the tamper-evident hash chain of the local audit log ($BLITZSTRIKE_HOME/audit.jsonl). Each record stores prev_hash + hash = sha256(prev + fields); editing or deleting any record breaks the chain. Returns {ok, total, chained, legacy, first_bad_line, error?} — ok:false names the first corrupted line. Use before generating a report or when you need to prove the audit trail was not altered.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(_auditVerify()) }] };
    },
  );

  // --- ORCHESTRATION OPS (planning / delegation / worktree / watchdog / prune) ---

  server.registerTool(
    "exposure_score",
    {
      title: "Exposure score — deterministic campaign rating (0-100, grade A-E)",
      description:
        "SCORE: compute the deterministic exposure rating from the findings + the server-recorded coverage signals. First a STATUS gate (not_rated / limited / rated: campaign completed, coverage signals present, not a retest, no severity filter, floors met), then a penalty per asset × weakness class (severity weight × proof factor, bounded increment for extra distinct weaknesses, bounded class spread), caps by the worst evidence still open, a grade A-E, top classes, next_cap_level (what holds the rating and what would move it) and the coverage summary. Pass findings (JSON array); coverage defaults to the active campaign's coverage_signals. It is NOT a security level: 100 means no weakness was found in the tested scope, never a proof of absence.",
      inputSchema: {
        findings: z.string().describe("JSON array of Finding objects (from finding_create / run_engagement)"),
        coverage: z.string().optional().describe("Optional JSON coverage signals (defaults to the active campaign's coverage_signals)"),
      },
    },
    async ({ findings, coverage }) => {
      let list: unknown;
      try { list = JSON.parse(findings); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid findings JSON" }) }] }; }
      let cov: unknown = _getCoverageSignals();
      if (coverage) { try { cov = JSON.parse(coverage); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid coverage JSON" }) }] }; } }
      const input = { findings: Array.isArray(list) ? list : [], coverage: cov } as Parameters<typeof _exposureScore>[0];
      return { content: [{ type: "text", text: JSON.stringify(_exposureScore(input)) }] };
    },
  );

  server.registerTool(
    "attack_path",
    {
      title: "Attack paths — declared links, path qualification, fix-first ranking",
      description:
        "ATTACK-PATH: given the campaign's findings (JSON array; a finding may carry enabled_by=[earlier finding ids] and proof_class in observed_in_artefact/identified_live/confirmed_lab/consequence_demonstrated), validate every declared link (unknown / self / forward-in-time / cycle are REJECTED; a withdrawn producer INVALIDATES the link), assemble paths from the accepted edges and label each by its weakest step (evidence_backed when every step is qualified, else possible), then rank fix_first by how many paths a remediation interrupts (ties: severity×proof). A rejected declaration is never a path edge.",
      inputSchema: {
        findings: z.string().describe("JSON array of Finding objects (use finding_create's enabled_by / proof_class fields)"),
      },
    },
    async ({ findings }) => {
      let list: unknown;
      try { list = JSON.parse(findings); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid findings JSON" }) }] }; }
      const arr = (Array.isArray(list) ? list : []) as Parameters<typeof _attackPathReport>[0];
      return { content: [{ type: "text", text: JSON.stringify(_attackPathReport(arr)) }] };
    },
  );

  server.registerTool(
    "framework_assessment",
    {
      title: "Framework technical assessment — ISO 27001 / GDPR 32 / NIS2 21(2) / AI Act 15",
      description:
        "COMPLIANCE: assess every mapped control of ISO/IEC 27001:2022 Annex A, GDPR art. 32, NIS2 art. 21(2) and AI Act art. 15 from this campaign's findings + the weakness classes the campaign TESTED. Each control gets exactly one of four states: weakness_observed (a counted finding maps to it) / none_observed_in_tested_scope (no such finding AND every class the control covers was tested) / not_tested / not_technically_assessable. No percentage, no grade, no compliance statement. Pass findings (JSON) + tested_classes (JSON array of class ids, e.g. [\"xss\",\"sql_injection\"]).",
      inputSchema: {
        findings: z.string().describe("JSON array of Finding objects"),
        tested_classes: z.string().optional().describe("JSON array of weakness classes the campaign tested (xss, sql_injection, ssrf, …)"),
      },
    },
    async ({ findings, tested_classes }) => {
      let list: unknown;
      try { list = JSON.parse(findings); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid findings JSON" }) }] }; }
      let tested: string[] = [];
      if (tested_classes) { try { const t = JSON.parse(tested_classes); tested = Array.isArray(t) ? t.map(String) : []; } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid tested_classes JSON" }) }] }; } }
      const inputs = (Array.isArray(list) ? list : []) as Parameters<typeof _frameworkAssessment>[0]["findings"];
      return { content: [{ type: "text", text: JSON.stringify(_frameworkAssessment({ findings: inputs, tested_classes: tested })) }] };
    },
  );

  server.registerTool(
    "retest_compare",
    {
      title: "Retest verdicts — compare a retest campaign against the base findings",
      description:
        "RETEST: compare the base campaign's findings with the retest campaign's findings (two JSON arrays). Every base finding gets one verdict — still_present / regressed (base was declared fixed) when a retest finding matches it (same CWE+location or title), or 'fixed' labelled 'Not reproduced at retest' when nothing matches; a retest finding that matches no base finding is 'new'. 'Not reproduced at retest' is NOT a proof of resolution (no negative control) — a new full campaign confirms it.",
      inputSchema: {
        base: z.string().describe("JSON array of the base campaign's findings"),
        retest: z.string().describe("JSON array of the retest campaign's findings"),
      },
    },
    async ({ base, retest }) => {
      let b: unknown, r: unknown;
      try { b = JSON.parse(base); r = JSON.parse(retest); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid findings JSON" }) }] }; }
      const inputs = { base: (Array.isArray(b) ? b : []) as Parameters<typeof _retestVerdicts>[0], retest: (Array.isArray(r) ? r : []) as Parameters<typeof _retestVerdicts>[1] };
      return { content: [{ type: "text", text: JSON.stringify(_retestVerdicts(inputs.base, inputs.retest)) }] };
    },
  );

  server.registerTool(
    "plan",
    {
      title: "Generate an engagement plan",
      description:
        "ORCHESTRATION: generate the deterministic engagement plan (phase order, tool per phase, evidence required, risk, permission) for a target + mode. This is the planning pass (like a planning sub-agent) — call ONCE at the start, then execute without re-planning.",
      inputSchema: {
        target: z.string().describe("Target (path or URL) — for context"),
        mode: z.string().optional().describe("Engagement mode"),
        state: z.string().optional().describe("Current phase (default: plan)"),
      },
    },
    async ({ target, mode, state }) => {
      const executedState = (state ?? "plan") as Parameters<typeof buildPlan>[2];
      const plan = buildPlan(true, mode ?? "bug-bounty", executedState);
      const guidance = computeGuidance(executedState, true);
      return { content: [{ type: "text", text: JSON.stringify({ target, mode: mode ?? "bug-bounty", plan, guidance }, null, 2) }] };
    },
  );

  server.registerTool(
    "compile_plan",
    {
      title: "Validate an LLM-proposed plan before execution",
      description:
        "ORCHESTRATION: the deterministic plan-compiler seam — pass the tasks you are about to execute (id, kind in discover/enumerate/test/exploit/verify/recover, target {url|host}, objective, optional vuln_class + depends_on), the allowed scope hosts, and the required vuln classes, and it REJECTS invalid tasks BEFORE anything runs: out-of-scope target, malformed/control-char host, duplicate (kind+target+objective), dangling dependency, dependency cycle, phase jump (exploit before a test on the same target, etc.), and coverage gaps (a required class with no task and no disposition). `valid` is true only when zero tasks are rejected AND every required class is covered or dispositioned. Run this after composing a plan and fix the rejected/missing entries before executing.",
      inputSchema: {
        tasks: z.array(z.object({
          id: z.string(),
          kind: z.enum(["discover", "enumerate", "test", "exploit", "verify", "recover"]),
          target: z.object({ url: z.string().optional(), host: z.string().optional(), port: z.number().optional() }),
          objective: z.string(),
          vuln_class: z.string().optional(),
          depends_on: z.array(z.string()).optional(),
        })).describe("Ordered list of proposed tasks."),
        allowed_hosts: z.array(z.string()).describe("In-scope hosts/domains (a host is in scope if it equals or is a subdomain of an entry; '*' allows all)."),
        required_classes: z.array(z.string()).describe("Vuln classes that MUST be covered (coverage floor)."),
        dispositions: z.array(z.object({
          vuln_class: z.string(),
          reason: z.enum(["not_applicable", "blocked_missing_auth", "blocked_missing_second_identity", "blocked_unreachable", "blocked_policy", "exhausted", "superseded"]),
          note: z.string().optional(),
        })).optional().describe("Typed reasons a required class is not tested (satisfies the coverage floor)."),
      },
    },
    async ({ tasks, allowed_hosts, required_classes, dispositions }) => {
      const result = _compilePlan({ tasks, scope: { allowed_hosts }, required_classes, dispositions });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  server.registerTool(
    "delegate",
    {
      title: "Plan subagent delegation (parallel-first)",
      description:
        "ORCHESTRATION: decompose a workstream list into parallel-first dispatch batches (named dependencies only) + the retry pattern. Fire every batch in ONE message; sequential is the exception. Returns batches so the LLM dispatches without re-deriving the dependency graph.",
      inputSchema: {
        tasks: z
          .array(
            z.object({
              id: z.string(),
              objective: z.string(),
              depends_on: z.array(z.string()).optional(),
            }),
          )
          .describe("Workstreams to delegate"),
      },
    },
    async ({ tasks }) => {
      const { batches, total } = decomposeBatches(tasks);
      return { content: [{ type: "text", text: JSON.stringify({ total, batches, retry: retryPattern("a workstream") }, null, 2) }] };
    },
  );

  server.registerTool(
    "task_start",
    {
      title: "Register a task with a checkpointed plan",
      description:
        "ORCHESTRATION: register a delegated workstream with an ordered plan (steps). Every step records a checkpoint so a failed workstream can be RESUMED from its last completed step instead of restarting. On-disk, so checkpoints survive restarts.",
      inputSchema: {
        task_id: z.string().describe("Unique task id (e.g. 'recon-api', 'audit-auth')"),
        objective: z.string().describe("What the task must accomplish"),
        plan: z.array(z.string()).describe("Ordered steps (e.g. ['recon','analyze','verify','report'])"),
      },
    },
    async ({ task_id, objective, plan }) => {
      return { content: [{ type: "text", text: JSON.stringify(taskStart(task_id, objective, plan), null, 2) }] };
    },
  );

  server.registerTool(
    "task_checkpoint",
    {
      title: "Record a task checkpoint",
      description:
        "ORCHESTRATION: record a checkpoint for a task step (in_progress / done / failed / blocked) with an optional note + output hash. Advancing 'done' moves current_step forward; a 'failed' checkpoint marks the task for resume.",
      inputSchema: {
        task_id: z.string().describe("Task id"),
        step: z.string().describe("Step name (must be in the plan)"),
        status: z.enum(["in_progress", "done", "failed", "blocked"]).describe("Checkpoint status"),
        note: z.string().optional().describe("What happened at this step"),
        output_hash: z.string().optional().describe("Hash of the artifacts produced (for resume dedup)"),
      },
    },
    async ({ task_id, step, status, note, output_hash }) => {
      return { content: [{ type: "text", text: JSON.stringify(taskCheckpoint(task_id, step, status, note, output_hash), null, 2) }] };
    },
  );

  server.registerTool(
    "task_status",
    {
      title: "Read a task's checkpoint state",
      description:
        "ORCHESTRATION: read a task's current state — status, current step, progress (done/total), remaining steps, and full checkpoint history. The orchestrator's deterministic view of where each workstream is.",
      inputSchema: {
        task_id: z.string().describe("Task id"),
      },
    },
    async ({ task_id }) => {
      return { content: [{ type: "text", text: JSON.stringify(taskStatus(task_id), null, 2) }] };
    },
  );

  server.registerTool(
    "task_resume",
    {
      title: "Resume a task from its last checkpoint",
      description:
        "ORCHESTRATION: compute the resume instruction for a failed/blocked task — the last completed checkpoint, the current step, the remaining steps, and the exact re-dispatch prompt (resume from where it stopped, not a fresh start).",
      inputSchema: {
        task_id: z.string().describe("Task id"),
      },
    },
    async ({ task_id }) => {
      return { content: [{ type: "text", text: JSON.stringify(taskResume(task_id), null, 2) }] };
    },
  );

  server.registerTool(
    "worktree",
    {
      title: "Isolate a git worktree",
      description:
        "ORCHESTRATION: create/list/remove an isolated git worktree so parallel workstreams don't conflict on the same files. add: `git worktree add -b <branch> <path>`; list: enumerate existing; remove: clean up after a workstream.",
      inputSchema: {
        action: z.enum(["add", "list", "remove"]).describe("Operation"),
        path: z.string().optional().describe("Path (for add/remove)"),
        branch: z.string().optional().describe("Branch name (for add; default auto)"),
      },
    },
    async ({ action, path, branch }) => {
      return { content: [{ type: "text", text: JSON.stringify(worktree(action, path, branch)) }] };
    },
  );

  server.registerTool(
    "watchdog",
    {
      title: "Check engagement health (stall detection)",
      description:
        "ORCHESTRATION: detect a stalled phase — no progress (idle > 15 min, no hypotheses). Returns STALLED / PROGRESSING / IDLE plus the concrete intervention so the LLM unblocks instead of looping.",
      inputSchema: {
        phase: z.string().describe("Current phase"),
        hypotheses: z.number().int().describe("Number of tracked hypotheses"),
        last_activity_ms: z.number().int().describe("Timestamp (ms) of last activity"),
      },
    },
    async ({ phase, hypotheses, last_activity_ms }) => {
      return { content: [{ type: "text", text: JSON.stringify(watchdog(phase, hypotheses, last_activity_ms)) }] };
    },
  );

  server.registerTool(
    "context_prune",
    {
      title: "Compact the engagement state",
      description:
        "ORCHESTRATION: produce a compact summary (phase, confirmed/pending/rejected counts, top findings) so the LLM can DROP raw detail from its context and keep only this. The engagement tracker is the source of truth — re-read it instead of relying on memory.",
      inputSchema: {
        phase: z.string().describe("Current phase"),
        findings: z.array(z.record(z.string(), z.unknown())).describe("Findings to compact"),
      },
    },
    async ({ phase, findings }) => {
      return { content: [{ type: "text", text: JSON.stringify(compactState(phase, findings)) }] };
    },
  );

  server.registerTool(
    "read_payload",
    {
      title: "Read a payload collection",
      description: "INTEL: read the full payload collection for a category (or a specific file).",
      inputSchema: {
        category: z.string().describe("Payload category name"),
        file: z.string().optional().describe("Specific file within the category (optional)"),
      },
    },
    async ({ category, file }) => {
      return { content: [{ type: "text", text: JSON.stringify(_readPayload(category, file)) }] };
    },
  );

  server.registerTool(
    "template_lookup",
    {
      title: "Look up nuclei detection templates",
      description: "INTEL: find nuclei YAML templates matching a CVE/tech/topic (11.9k templates).",
      inputSchema: {
        topic: z.string().describe("CVE id, tech, or keyword (e.g. 'CVE-2021-44228', 'wordpress')"),
        limit: z.number().int().optional().describe("Max templates to return (default 10)"),
      },
    },
    async ({ topic, limit }) => {
      return { content: [{ type: "text", text: JSON.stringify(_templateLookup(topic, limit ?? 10)) }] };
    },
  );

  // -------------------------------------------------------------------------
  // FINDINGS + EVIDENCE (evidence-first finding engine)
  // -------------------------------------------------------------------------

  server.registerTool(
    "finding_create",
    {
      title: "Create a canonical finding",
      description:
        "FINDINGS: create a canonical, evidence-first finding. Severity describes impact; confidence (deterministic) describes certainty. Default status=detected (hypothesis-pending). Pass `evidence` (JSON array of {type, description, content}) to attach observed artifacts AT CREATION — a finding must never be born empty when you already hold the artifact (headers, URL, response body).",
      inputSchema: {
        title: z.string().describe("Finding title"),
        target_type: z.string().optional().describe("Target type (web/api/source/mobile/network/other)"),
        host: z.string().optional().describe("Target host"),
        endpoint: z.string().optional().describe("Target endpoint/path"),
        severity: z.string().describe("Severity: critical/high/medium/low/informational"),
        cwe: z.string().optional().describe("CWE id (e.g. CWE-89)"),
        source_type: z.string().describe("Source type (e.g. request_parameter, post_body, header, cookie, file)"),
        source_name: z.string().describe("Source name"),
        sink_type: z.string().describe("Sink type (e.g. sql_execution, command_execution, file_operations)"),
        sink_symbol: z.string().optional().describe("Sink symbol (e.g. '->query(')"),
        chain_id: z.string().optional().describe("Escalation chain id"),
        proof_class: z.enum(["observed_in_artefact", "identified_live", "confirmed_lab", "consequence_demonstrated"]).optional().describe("Proof class for attack-path qualification: observed_in_artefact / identified_live / confirmed_lab / consequence_demonstrated"),
        enabled_by: z.string().optional().describe("JSON array of earlier finding ids whose result this finding used (declared link for attack_path)"),
        evidence: z.string().optional().describe("JSON array of evidence entries: [{type, description, content?}] — attached at creation (redacted + SHA-256 tagged)"),
      },
    },
    async ({ title, target_type, host, endpoint, severity, cwe, source_type, source_name, sink_type, sink_symbol, chain_id, proof_class, enabled_by, evidence }) => {
      let evs: Array<{ type: string; description: string; content?: string }> = [];
      if (evidence) {
        try { evs = JSON.parse(evidence); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid evidence JSON" }) }] }; }
      }
      let enabledBy: string[] | undefined;
      if (enabled_by) {
        try {
          const parsed = JSON.parse(enabled_by);
          if (Array.isArray(parsed)) enabledBy = parsed.map(String);
        } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid enabled_by JSON — pass a JSON array of finding ids" }) }] }; }
      }
      const f = makeFinding({
        title,
        target: { type: (target_type as FindingTarget["type"]) ?? "web", host, endpoint },
        severity: (severity as Severity) ?? "medium",
        cwe,
        source: { type: source_type, name: source_name },
        sink: { type: sink_type, symbol: sink_symbol },
        chainId: chain_id ?? null,
        ...(proof_class ? { proofClass: proof_class } : {}),
        ...(enabledBy?.length ? { enabledBy } : {}),
        status: "detected",
        evidence: evs as Array<{ type: EvidenceType; description: string; content?: string }>,
      });
      const empty = (f.evidence ?? []).length === 0;
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ...f,
            _warning: empty ? "finding created with NO evidence — if you hold the observed artifact (headers/URL/body), attach it now via `evidence` or finding_attach_evidence" : undefined,
          }),
        }],
      };
    },
  );

  server.registerTool(
    "finding_transition",
    {
      title: "Advance a finding lifecycle (STATEFUL)",
      description:
        "FINDINGS: advance a canonical Finding through its lifecycle (detected->triaged->hypothesis->validating->confirmed, then the retest loop confirmed->retesting->fixed|still_vulnerable) and RETURN the updated finding. STATEFUL — pass the FULL finding JSON (from finding_create / run_engagement), not a status string. Rejects illegal transitions with the legal next states. To confirm FROM a live verdict use strike_resolve; to re-verify a confirmed finding use retest_finding.",
      inputSchema: {
        finding: z.string().describe("JSON of the canonical Finding object (from finding_create / run_engagement)"),
        to: z.string().describe("Target status (triaged/hypothesis/validating/confirmed/false_positive/rejected/blocked/out_of_scope)"),
      },
    },
    async ({ finding, to }) => {
      let f: Finding;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON — pass the full Finding object, not a status string" }) }] }; }
      const from = f.status ?? "detected";
      if (!_canTransition(from, to as FindingStatus)) {
        return { content: [{ type: "text", text: JSON.stringify({ error: `illegal transition ${from} -> ${to}`, from, legal_next: _LIFECYCLE[from] ?? [] }) }] };
      }
      const updated = _transition(f, to as FindingStatus);
      const terminal = (_LIFECYCLE[updated.status] ?? []).length === 0;
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ...updated,
            transition: `${from} -> ${updated.status}`,
            ...(terminal ? { hint: "TERMINAL state reached. A 'confirmed' claim must be evidence-backed (strike_verify -> strike_resolve); otherwise treat it as unverified. Then generate_report." } : { next: _LIFECYCLE[updated.status] ?? [] }),
          }),
        }],
      };
    },
  );

  server.registerTool(
    "retest_finding",
    {
      title: "Re-verify a confirmed finding (retest loop)",
      description:
        "FINDINGS: re-verify a CONFIRMED (or still_vulnerable/inconclusive) finding to check whether the vendor patched it. Pass the full finding JSON + the retest verdict: 'fixed' (exploit no longer reproduces — patch applied), 'still_vulnerable' (still exploitable), or 'inconclusive' (could NOT determine — WAF blocked / target down / missing login / evidence insufficient; one failed request proves nothing). Advances confirmed -> retesting -> fixed|still_vulnerable|inconclusive and records the verdict + reason as evidence. Run strike_verify FIRST to get the live verdict, then record it here.",
      inputSchema: {
        finding: z.string().describe("JSON of the canonical Finding object (status confirmed, still_vulnerable, or inconclusive)"),
        verdict: z.enum(["fixed", "still_vulnerable", "inconclusive"]).describe("Retest outcome: fixed (patch applied), still_vulnerable (still exploitable), or inconclusive (could not determine)"),
        reason: z.string().describe("Short note: what changed / what still reproduces / what blocked the check"),
        evidence: z.string().optional().describe("Optional JSON array of evidence entries [{type, description, content}]"),
      },
    },
    async ({ finding, verdict, reason, evidence }) => {
      let f: Finding;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON — pass the full Finding object" }) }] }; }
      const from = f.status ?? "detected";
      if (!(from === "confirmed" || from === "still_vulnerable" || from === "inconclusive")) {
        return { content: [{ type: "text", text: JSON.stringify({ error: `retest only valid from 'confirmed'/'still_vulnerable'/'inconclusive', not '${from}'`, legal_next: _LIFECYCLE[from] ?? [] }) }] };
      }
      let ev: Array<{ type: string; description: string; content?: string }> = [];
      if (evidence) { try { ev = JSON.parse(evidence); } catch { ev = []; } }
      const updated = _retestFinding(f, { verdict, reason, evidence: ev as Array<Parameters<typeof _makeEvidence>[0]> });
      const hint = updated.status === "fixed"
        ? "FIXED — the vendor patched it. The retest closes this finding's loop."
        : updated.status === "inconclusive"
          ? "INCONCLUSIVE — could not determine (blocker). One failed request proves nothing; re-retest via retest_finding once the blocker clears."
          : "STILL_VULNERABLE — re-retest later via retest_finding after the next patch window.";
      return {
        content: [{
          type: "text",
          text: JSON.stringify({ ...updated, transition: `${from} -> retesting -> ${updated.status}`, hint }),
        }],
      };
    },
  );

  server.registerTool(
    "capture_false_positive",
    {
      title: "Capture a verified false positive (self-hardening)",
      description:
        "SELF-HARDENING: record a VERIFIED false positive (a code pattern the detector flagged but live verification ruled out) into the writable benchmark corpus, so the next run_benchmark measures whether the detector STILL flags it. Pass the triggering CODE + language + detector + a short note. Every capture makes the detector more precise — close the loop, never just discard a refuted lead.",
      inputSchema: {
        code: z.string().describe("The code snippet that triggered the false detection"),
        language: z.string().describe("Language: php/javascript/typescript/python/java"),
        detector: z.enum(["taint", "complex_bugs", "route_confusion"]).optional().describe("Which detector flagged it"),
        note: z.string().optional().describe("Short note on why it was a false positive"),
        sink_type: z.string().optional().describe("The sink type the detector claimed"),
      },
    },
    async ({ code, language, detector, note, sink_type }) => {
      const r = captureFalsePositive({ code, language, detector: detector as "taint" | "complex_bugs" | "route_confusion" | undefined, note, sink_type });
      return { content: [{ type: "text", text: JSON.stringify({ saved: r.path, id: r.entry.id, hint: "Captured as a safe corpus entry. Re-run run_benchmark — if it shows still_flagged, that detector needs a suppression." }) }] };
    },
  );

  server.registerTool(
    "confidence_score",
    {
      title: "Compute deterministic confidence",
      description:
        "FINDINGS: compute a deterministic weighted confidence score (static/data-flow/reachability/preconditions/validation/negative-control). Never an AI opinion. DETERMINISTIC — identical inputs give the identical score, so never retry with the same factors. The score does NOT change a finding; use strike_resolve (finding + verdict) to attach a confidence + advance the lifecycle.",
      inputSchema: {
        static_analysis: z.boolean().optional(),
        data_flow: z.boolean().optional(),
        reachability: z.boolean().optional(),
        preconditions: z.boolean().optional(),
        runtime_validation: z.boolean().optional(),
        negative_control: z.boolean().optional(),
      },
    },
    async (factors) => {
      const score = _computeConfidence(factors);
      return { content: [{ type: "text", text: JSON.stringify({ score, level: _confidenceLevel(score), note: "deterministic — same factors = same score; do not retry. Attach to a finding via strike_resolve." }) }] };
    },
  );

  server.registerTool(
    "confidence_weights",
    {
      title: "Get/set confidence weights",
      description:
        "FINDINGS: inspect or override the deterministic confidence weights (configurable per the framework spec). Pass `set` (JSON object of weight overrides) to change them; omit to read the current weights.",
      inputSchema: {
        set: z.string().optional().describe("JSON object of weight overrides (e.g. {\"data_flow\":0.3})"),
      },
    },
    async ({ set }) => {
      if (set) {
        let w: Record<string, number>;
        try { w = JSON.parse(set); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid JSON" }) }] }; }
        _setConfidenceWeights(w);
      }
      return { content: [{ type: "text", text: JSON.stringify({ weights: _getConfidenceWeights() }) }] };
    },
  );

  server.registerTool(
    "finding_attach_evidence",
    {
      title: "Attach evidence to a finding",
      description:
        "FINDINGS: attach a redacted, SHA-256-tagged evidence record to an existing canonical finding (without advancing its lifecycle). Pass role (proof = the request/response that triggered it; baseline = the normal request showing the differential; verification = the negative control/marker; supporting = anything else) so the finding's evidence stays structured. A reproducible PoC needs proof + baseline + verification.",
      inputSchema: {
        finding: z.string().describe("JSON of the Finding object"),
        type: z.string().describe("Evidence type (source_location/response/validation_result/negative_control/...)"),
        description: z.string().describe("Evidence description"),
        role: z.enum(["proof", "baseline", "verification", "supporting"]).optional().describe("Evidence role (default supporting)"),
        content: z.string().optional().describe("Evidence artifact content"),
      },
    },
    async ({ finding, type, description, role, content }) => {
      let f: Finding;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON" }) }] }; }
      const ev = _makeEvidence({ type: type as EvidenceType, role: role as EvidenceRole | undefined, description, artifacts: content ? [{ name: "artifact", kind: "evidence", content }] : [] });
      const updated = _attachEvidence(f, ev);
      return { content: [{ type: "text", text: JSON.stringify({ ...updated, roles: _evidenceRoles(updated.evidence) }) }] };
    },
  );

  server.registerTool(
    "verify_evidence",
    {
      title: "Ground a claimed evidence quote in real tool output",
      description:
        "EVIDENCE: deterministically check that a claimed evidence string is a verbatim (or traceable) substring of the ACTUAL tool output — the mechanical anti-hallucination gate. Pass the claimed quote (evidence) + the real output it purports to quote (output, or outputs: [...] for multi-receipt), and get a verdict: grounded (exact/normalized/line-span match with a byte span), envelope (lines present but scattered — weak, prefer a verbatim quote), ungrounded (quote not locatable -> reject/downgrade the finding), or inconclusive (output truncated, can neither confirm nor refute). Run this BEFORE attaching evidence to a finding so a paraphrase can never masquerade as a quote.",
      inputSchema: {
        evidence: z.string().describe("The claimed evidence string (what the model says it observed)."),
        output: z.string().optional().describe("The actual tool output (single receipt)."),
        outputs: z.array(z.string()).optional().describe("Multiple actual tool outputs (cross-receipt projection)."),
        truncated: z.boolean().optional().describe("Mark the output as truncated (then 'not found' is inconclusive, not a rejection)."),
      },
    },
    async ({ evidence, output, outputs, truncated }) => {
      const receipts = outputs ?? (output !== undefined ? [output] : []);
      if (receipts.length === 0) return { content: [{ type: "text", text: JSON.stringify({ error: "pass `output` or `outputs`" }) }] };
      return { content: [{ type: "text", text: JSON.stringify(_verifyEvidenceGrounding(evidence, receipts, { truncated })) }] };
    },
  );

  server.registerTool(
    "traffic_record",
    {
      title: "Record a live HTTP request/response exchange",
      description:
        "EVIDENCE: capture an actual HTTP request/response pair into the session traffic ledger (redacted + SHA-256 integrity-tagged). Pass the method, url, request/response headers + bodies, and status. This is the automatic evidence source — instead of the model recalling what it saw, the real exchange is stored and can be grounded against later via traffic_evidence / verify_evidence. Record every state-changing or probe request so the finding's quote is traceable to a byte that actually appeared.",
      inputSchema: {
        method: z.string().describe("HTTP method (GET/POST/...)."),
        url: z.string().describe("Full request URL."),
        status: z.number().int().describe("Response status code."),
        request_headers: z.record(z.string(), z.string()).optional().describe("Request headers."),
        request_body: z.string().optional().describe("Request body."),
        response_headers: z.record(z.string(), z.string()).optional().describe("Response headers."),
        response_body: z.string().optional().describe("Response body (the text the finding will quote)."),
        note: z.string().optional().describe("What this exchange proved."),
      },
    },
    async (input) => {
      const ex = _recordExchange(input);
      return { content: [{ type: "text", text: JSON.stringify(ex) }] };
    },
  );

  server.registerTool(
    "traffic_list",
    {
      title: "List / get recorded HTTP exchanges",
      description:
        "EVIDENCE: list the captured session traffic (newest first), filter by method/url/status/limit, or pass an exchange id to fetch one in full. Each exchange is redacted + SHA-256-tagged. Use this to see exactly what request/response was actually sent/received before you quote it as evidence.",
      inputSchema: {
        id: z.string().optional().describe("Exchange id (e.g. TRAFFIC-000001) to fetch one; omit to list."),
        method: z.string().optional().describe("Filter by HTTP method."),
        url: z.string().optional().describe("Filter by URL substring."),
        status: z.number().int().optional().describe("Filter by response status."),
        limit: z.number().int().optional().describe("Max exchanges to return."),
      },
    },
    async ({ id, method, url, status, limit }) => {
      if (id) {
        const ex = _getExchange(id);
        return { content: [{ type: "text", text: JSON.stringify(ex ?? { error: `no exchange '${id}'` }) }] };
      }
      const list = _listExchanges({ method, url, status, limit });
      return { content: [{ type: "text", text: JSON.stringify({ count: list.length, stats: _trafficStats(), exchanges: list }) }] };
    },
  );

  server.registerTool(
    "traffic_evidence",
    {
      title: "Ground a claimed evidence quote against recorded traffic",
      description:
        "EVIDENCE: the automatic byte-exact evidence check — verify that a claimed evidence string is grounded in the ACTUAL recorded traffic (the response bodies you captured via traffic_record). Returns grounded/envelope/ungrounded/inconclusive with the match method + span. Pass an exchange id to restrict to one exchange, or omit to project across all recorded traffic. This ties the traffic recorder to verify_evidence so a paraphrase can never masquerade as a quote.",
      inputSchema: {
        evidence: z.string().describe("The claimed evidence string."),
        exchange_id: z.string().optional().describe("Restrict grounding to one exchange id."),
      },
    },
    async ({ evidence, exchange_id }) => {
      return { content: [{ type: "text", text: JSON.stringify(_groundTrafficEvidence(evidence, exchange_id)) }] };
    },
  );

  server.registerTool(
    "traffic_clear",
    {
      title: "Clear the session traffic ledger",
      description: "EVIDENCE: clear all recorded HTTP exchanges (e.g. between engagements). Returns the number cleared.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify({ cleared: _clearTraffic() }) }] };
    },
  );

  server.registerTool(
    "traffic_recorder",
    {
      title: "Install / remove the automatic fetch traffic recorder",
      description:
        "EVIDENCE: install (or remove) a global fetch wrapper that AUTO-records every HTTP request/response the toolbelt makes into the traffic ledger — so evidence is captured without the model remembering to call traffic_record. Pass action='install' (idempotent), 'uninstall', or 'status'. Optional methods=['POST'] limits recording to state-changing requests (skips recon GET noise). Enabled traffic lets confirm/strike_verify ground evidence byte-exactly. Never breaks the real request: any recording error is swallowed.",
      inputSchema: {
        action: z.enum(["install", "uninstall", "status"]).describe("install / uninstall / status"),
        methods: z.array(z.string()).optional().describe("Only record these HTTP methods (default: all)."),
      },
    },
    async ({ action, methods }) => {
      if (action === "install") {
        const r = _installTrafficRecorder({ methods });
        return { content: [{ type: "text", text: JSON.stringify({ ...r, status: "installed", already: !r.installed }) }] };
      }
      if (action === "uninstall") {
        _uninstallTrafficRecorder();
        return { content: [{ type: "text", text: JSON.stringify({ status: "uninstalled", installed: _isTrafficRecorderInstalled() }) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify({ status: _isTrafficRecorderInstalled() ? "installed" : "not_installed", stats: _trafficStats() }) }] };
    },
  );

  server.registerTool(
    "finding_evidence_roles",
    {
      title: "Summarize a finding's evidence by role",
      description:
        "FINDINGS: given a finding, return its evidence broken down by role (proof/baseline/verification/supporting) + a `reproducible` flag (true only when it has proof + baseline + verification). Check this before submitting a report: a finding that is not `reproducible` is missing the trigger/differential/negative-control evidence a HackerOne-grade PoC needs.",
      inputSchema: {
        finding: z.string().describe("JSON of the Finding object"),
      },
    },
    async ({ finding }) => {
      let f: Finding;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON" }) }] }; }
      const roles = _evidenceRoles(f.evidence ?? []);
      const missing = [
        !roles.proof ? "proof (trigger request/response)" : null,
        !roles.baseline ? "baseline (normal request)" : null,
        !roles.verification ? "verification (negative control/marker)" : null,
      ].filter(Boolean);
      return { content: [{ type: "text", text: JSON.stringify({ ...roles, missing: missing.length ? missing : undefined, hint: roles.reproducible ? "reproducible — evidence complete" : "NOT reproducible — attach the missing roles via finding_attach_evidence" }) }] };
    },
  );

  server.registerTool(
    "retest_context",
    {
      title: "Build the retest context for a confirmed finding",
      description:
        "RETEST: given a CONFIRMED (or still_vulnerable/inconclusive) finding, return everything needed to re-verify it in one shot: the finding's key fields (target/method/param/severity), its PoC evidence grouped by role (proof/baseline/verification) + reproducible flag, the active operation constraints (red lines), and the current goal state. Then re-run the proof request and record the verdict with retest_finding.",
      inputSchema: {
        finding: z.string().describe("JSON of the Finding object to retest"),
      },
    },
    async ({ finding }) => {
      let f: Finding;
      try { f = JSON.parse(finding); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid finding JSON" }) }] }; }
      const ev = f.evidence ?? [];
      const roles = _evidenceRoles(ev);
      const byRole: Record<string, Array<{ evidence_id: string; type: string; description: string; artifacts: string[] }>> = { proof: [], baseline: [], verification: [], supporting: [] };
      for (const e of ev) byRole[e.role].push({ evidence_id: e.evidence_id, type: e.type, description: e.description, artifacts: e.artifacts.map((a) => a.name) });
      const missing = (["proof", "baseline", "verification"] as const).filter((r) => !roles[r]);
      const goals = _goalStatus();
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            finding: {
              id: f.id,
              status: f.status,
              title: f.title,
              severity: f.classification?.severity,
              cwe: f.classification?.cwe,
              target: f.target,
              method: f.target?.method,
              param: f.target?.param,
            },
            poc: { ...byRole, reproducible: roles.reproducible, missing: missing.length ? missing : undefined },
            constraints: _listConstraints(),
            goals: { all_met: goals.all_met, met: goals.met, total: goals.total },
            retest_hint: "Re-run the proof request (or the original PoC path) against the CURRENT target. Still reproduces → retest_finding(verdict=still_vulnerable); no longer reproduces → fixed; a blocker (WAF/target down/missing login) prevents a verdict → inconclusive.",
          }),
        }],
      };
    },
  );

  server.registerTool(
    "redact",
    {
      title: "Redact secrets from text",
      description:
        "EVIDENCE: redact passwords/API keys/tokens/cookies/private keys from text before persisting evidence or reporting.",
      inputSchema: { text: z.string().describe("Text to redact") },
    },
    async ({ text }) => {
      return { content: [{ type: "text", text: JSON.stringify({ redacted: _redactSecrets(text) }) }] };
    },
  );

  // -------------------------------------------------------------------------
  // EAGLE-EYE DATA-FLOW (§7-11)
  // -------------------------------------------------------------------------

  server.registerTool(
    "trace_data_flow",
    {
      title: "Trace source-to-sink data flow",
      description:
        "EAGLE-EYE: trace data flow in a file — classify sources, sinks, sanitizers, and authorization gates. Returns candidates (reachable+unsanitized), sanitized (not findings), and authorized (lower priority).",
      inputSchema: { path: z.string().describe("Source file path") },
    },
    async ({ path }) => {
      const r = traceDataFlow(path);
      const taintedSinks = [...new Set(r.candidates.map((c) => c.sink?.id ?? "unknown"))];
      const guidance = nextSteps({
        tier: "eagle-eye",
        hasFindings: r.candidates.length > 0,
        sanitizedCount: r.sanitized.length,
        taintedSinks,
      });
      return { content: [{ type: "text", text: JSON.stringify({ ...r, next_steps: guidance }) }] };
    },
  );

  server.registerTool(
    "variant_analysis",
    {
      title: "Group findings by root cause",
      description:
        "EAGLE-EYE: variant analysis — group data-flow candidates by root cause (sink category + source), deduplicating identical patterns across files.",
      inputSchema: { path: z.string().describe("Source directory path") },
    },
    async ({ path }) => {
      const { iterSourceFiles } = await import("./scanner.js");
      const files = iterSourceFiles(path, 5000);
      const results = files.map((f) => traceDataFlow(f));
      const groups = groupVariants(results);
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            files_analyzed: files.length,
            total_candidates: results.reduce((n, r) => n + r.candidates.length, 0),
            variant_groups: groups.length,
            groups,
          }),
        }],
      };
    },
  );

  // -------------------------------------------------------------------------
  // TAINT (§7 inter-procedural)
  // -------------------------------------------------------------------------

  server.registerTool(
    "taint_scan",
    {
      title: "Inter-procedural taint analysis",
      description:
        "EAGLE-EYE: real taint tracking — variable assignment, cross-function flow, and sanitizer awareness. Finds tainted data reaching sinks even across function boundaries.",
      inputSchema: { path: z.string().describe("Source file path") },
    },
    async ({ path }) => {
      const r = analyzeTaint(path);
      const taintedSinks = [...new Set(r.findings.map((f) => f.sink))];
      const guidance = nextSteps({
        tier: "eagle-eye",
        hasFindings: r.findings.length > 0,
        sanitizedCount: r.suppressed,
        taintedSinks,
      });
      return { content: [{ type: "text", text: JSON.stringify({ ...r, next_steps: guidance }) }] };
    },
  );

  server.registerTool(
    "eagle_eye2",
    {
      title: "Whole-program interprocedural taint (EAGLE-EYE 2.0)",
      description:
        "EAGLE-EYE 2.0: whole-program data-flow on a PHP AST — call-graph-aware interprocedural taint with return propagation, by-reference alias tracking, ternary/conditional merge, context-sensitive sanitizers, and authorization-gate detection. Prefer this over taint_scan for accurate cross-function reachability.",
      inputSchema: { path: z.string().describe("Source file path (PHP)") },
    },
    async ({ path }) => {
      const r = analyzeDataFlow2(path);
      const taintedSinks = [...new Set(r.findings.map((f) => f.sink))];
      const authGated = r.findings.filter((f) => f.auth_gated).length;
      const guidance = nextSteps({
        tier: "eagle-eye",
        hasFindings: r.findings.length > 0,
        sanitizedCount: r.suppressed,
        taintedSinks,
      });
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            file: r.file,
            findings: r.findings.length,
            suppressed: r.suppressed,
            auth_gated: authGated,
            interprocedural: r.findings.filter((f) => f.interprocedural).length,
            functions: r.summary.functions,
            methods: r.summary.methods,
            call_edges: r.summary.edges,
            entry_points: r.summary.entry_points,
            unreachable: r.summary.unreachable,
            results: r.findings,
            next_steps: guidance,
          }),
        }],
      };
    },
  );

  server.registerTool(
    "route_scan",
    {
      title: "Route-confusion & dispatch-abuse scan",
      description:
        "Route confusion (separate class from source→sink taint): detect attacker-controlled dispatch (call_user_func/forward/dispatch), dynamic method calls ($obj->$m()), dynamic include (LFI), batch/proxy forwarding without per-route auth re-check, and route matching without path normalization.",
      inputSchema: { path: z.string().describe("Source file path (PHP)") },
    },
    async ({ path }) => {
      const code = readFileSync(path, "utf8");
      const findings = detectRouteConfusion(code, path);
      return {
        content: [{
          type: "text",
          text: JSON.stringify({ file: path, findings }),
        }],
      };
    },
  );

  server.registerTool(
    "complex_scan",
    {
      title: "Complex-bug scan (deserialization / type juggling / mass assignment / prototype pollution / CRLF / path confusion / SSRF / XXE / SSTI / wrong-context sanitization / missing authz+nonce)",
      description:
        "Complex-bug detection beyond taint: deserialization→POP gadget chain (unserialize + magic method), type juggling (loose ==/!= vs hash/secret), mass assignment (extract/parse_str without a safe flag), prototype pollution (unsafe merge of request data), CRLF/header injection (user input into a header), path confusion (user input into a file path without canonicalization), SSRF (user-controlled URL with no host allowlist), XXE (user XML parsed without disabling entities), SSTI (user input into a template render with no sandbox), wrong-context sanitization (sanitize_text_field() into a SQL query), missing authorization/nonce on WordPress entry points (wp_ajax_* / admin_post_* / register_rest_route without current_user_can, nonce verification, or permission_callback), CORS misconfiguration (reflected/wildcard origin + credentials), XSS (user input into a DOM sink: innerHTML / dangerouslySetInnerHTML / document.write / .html / eval), and subdomain takeover (CNAME/AliasTarget to a claimable service).",
      inputSchema: { path: z.string().describe("Source file path") },
    },
    async ({ path }) => {
      const code = readFileSync(path, "utf8");
      const findings = detectComplexBugs(code, path);
      return {
        content: [{
          type: "text",
          text: JSON.stringify({ file: path, findings }),
        }],
      };
    },
  );

  server.registerTool(
    "diff_analyze",
    {
      title: "Differential security analysis",
      description:
        "PHASE 4: compare two versions of code (files or a git commit range) and surface only security-sensitive changes — new vulnerabilities, fixed vulnerabilities, new sinks/sources, removed sanitizers, and removed authorization gates.",
      inputSchema: {
        old_path: z.string().optional().describe("Old file path"),
        new_path: z.string().optional().describe("New file path"),
        old_code: z.string().optional().describe("Old source code (when not using paths)"),
        new_code: z.string().optional().describe("New source code (when not using paths)"),
        language: z.string().optional().describe("Language (php/javascript/python/java); auto-detected from path if omitted"),
        repo: z.string().optional().describe("Git repo path (for git-diff mode)"),
        base: z.string().optional().describe("Git base ref (default HEAD~1)"),
        head: z.string().optional().describe("Git head ref (default HEAD)"),
      },
    },
    async ({ old_path, new_path, old_code, new_code, language, repo, base, head }) => {
      if (repo) {
        const r = analyzeGitDiff(repo, base ?? "HEAD~1", head ?? "HEAD");
        return { content: [{ type: "text", text: JSON.stringify(r) }] };
      }
      let result;
      if (old_path && new_path) {
        result = analyzeDifferentialFiles(old_path, new_path, language);
      } else if (old_code !== undefined && new_code !== undefined) {
        result = analyzeDifferential(old_code, new_code, language ?? "php", new_path ?? "target");
      } else {
        return { content: [{ type: "text", text: JSON.stringify({ error: "provide (old_path+new_path), (old_code+new_code), or (repo)" }) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify(result) }] };
    },
  );

  server.registerTool(
    "patch_analyze",
    {
      title: "Patch reversal (1-day weaponization)",
      description:
        "1-DAY: read a security patch (old vs new code) and REVERSE it — find what the patch ADDED to make the code safer (sanitizer, auth/nonce gate, parameterized query, validation) or REMOVED (a dangerous sink), and reconstruct the vulnerability in the OLD version. Each reversal carries a DERIVED mine_signature to sweep unpatched installs via variant_scan(root, { signature: mine_signature }).",
      inputSchema: {
        old_path: z.string().optional().describe("Old file path"),
        new_path: z.string().optional().describe("New file path"),
        old_code: z.string().optional().describe("Old source code (when not using paths)"),
        new_code: z.string().optional().describe("New source code (when not using paths)"),
        language: z.string().optional().describe("Language (default php)"),
      },
    },
    async ({ old_path, new_path, old_code, new_code, language }) => {
      if (old_path && new_path) {
        return { content: [{ type: "text", text: JSON.stringify(analyzePatchFiles(old_path, new_path, language)) }] };
      }
      if (old_code !== undefined && new_code !== undefined) {
        return { content: [{ type: "text", text: JSON.stringify(analyzePatch(old_code, new_code, language ?? "php")) }] };
      }
      return { content: [{ type: "text", text: JSON.stringify({ error: "provide (old_path+new_path) or (old_code+new_code)" }) }] };
    },
  );

  server.registerTool(
    "incremental_scan",
    {
      title: "Incremental scan (CI)",
      description:
        "EAGLE-EYE: analyze only the files changed between two git refs (default HEAD~1..HEAD) — the fast CI pass. Runs the taint + data-flow engine on just the changed source files and skips unchanged ones; the full-scan path (run_engagement / enrich_scan) remains authoritative.",
      inputSchema: {
        repo: z.string().describe("Path to the git repo."),
        base: z.string().optional().describe("Base ref (default HEAD~1)."),
        head: z.string().optional().describe("Head ref (default HEAD)."),
      },
    },
    async ({ repo, base, head }) => {
      return { content: [{ type: "text", text: JSON.stringify(_analyzeChangedFiles(repo, base ?? "HEAD~1", head ?? "HEAD")) }] };
    },
  );

  server.registerTool(
    "list_frameworks",
    {
      title: "List supported frameworks",
      description:
        "PHASE 5: list the web frameworks Blitz Strike understands for framework-aware security analysis (Laravel, WordPress, Express, Next.js, Django, FastAPI, Spring).",
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify({ frameworks: listFrameworks() }) }] };
    },
  );

  server.registerTool(
    "detect_framework",
    {
      title: "Detect web framework",
      description:
        "PHASE 5: detect the web framework used by a source file (reads the file, then scores each framework's detection signals for the file's language).",
      inputSchema: {
        path: z.string().optional().describe("Source file path (alternative: code)"),
        code: z.string().optional().describe("Source code directly (alternative to path)"),
        language: z.string().optional().describe("Language (auto-detected from path if omitted)"),
      },
    },
    async ({ path, code, language }) => {
      let src = code ?? "";
      let lang = language;
      if (path && !code) {
        try {
          src = readFileSync(path, "utf8");
        } catch {
          return { content: [{ type: "text", text: JSON.stringify({ error: `cannot read ${path}` }) }] };
        }
        lang = lang ?? detectLanguage(path)?.language ?? "php";
      }
      const d = detectFramework(src, lang ?? "php");
      const scan = d.framework ? scanFramework(src, d.framework) : null;
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            framework: d.framework,
            language: d.language,
            candidates: d.candidates,
            scan,
          }),
        }],
      };
    },
  );

  server.registerTool(
    "favicon_hash",
    {
      title: "Favicon MMH3 hash (Shodan-style asset fingerprint)",
      description:
        "RECON: compute the Shodan-compatible MurmurHash3 (MMH3) fingerprint of a favicon (or any raw bytes) — the strongest pivoting signal for web assets: the SAME favicon hash means the SAME product/tech even across unrelated hosts. Pass base64/hex-encoded favicon bytes (or the response body to also get its SHA-256 for content dedup). Use to fingerprint a live target, dedup assets by body hash, and pivot to every host serving the same favicon.",
      inputSchema: {
        data: z.string().describe("Favicon bytes as base64 (default) or hex"),
        encoding: z.enum(["base64", "hex"]).optional().describe("How `data` is encoded (default base64)"),
        body: z.string().optional().describe("Optional response body — returns its SHA-256 for content-based asset dedup"),
      },
    },
    async ({ data, encoding, body }) => {
      const bytes = _decodeFavicon(data, encoding ?? "base64");
      if (!bytes) return { content: [{ type: "text", text: JSON.stringify({ error: "invalid favicon data" }) }] };
      const bundle = _fingerprintBundle(bytes, body ?? "");
      return { content: [{ type: "text", text: JSON.stringify(bundle) }] };
    },
  );

  server.registerTool(
    "framework_intel",
    {
      title: "Framework security knowledge",
      description:
        "PHASE 5: return a framework's security knowledge (sources, sinks, sanitizers, auth gates, routing, ORM, middleware, and — for WordPress — the P1-P6 vulnerability pattern taxonomy: RCE / upload / ATO / reset / priv-esc / AJAX-REST-authz, each with signals, detect, fixed, and anchor WPVDB ids) and optionally scan code with those patterns.",
      inputSchema: {
        framework: z.string().describe("Framework id (see list_frameworks)"),
        code: z.string().optional().describe("Optional source code to scan with the framework's patterns"),
      },
    },
    async ({ framework, code }) => {
      const profile = frameworkProfile(framework);
      if (!profile) {
        return { content: [{ type: "text", text: JSON.stringify({ error: `unknown framework: ${framework}` }) }] };
      }
      const out: Record<string, unknown> = { profile };
      if (code !== undefined) out.scan = scanFramework(code, framework);
      return { content: [{ type: "text", text: JSON.stringify(out) }] };
    },
  );

  server.registerTool(
    "browser_validate",
    {
      title: "Browser validation (Playwright)",
      description:
        "PHASE 6: validate a static-analysis HYPOTHESIS by driving a real headless Chromium. Checks: dom_xss, open_redirect, auth_bypass, csrf. Use only when necessary — to confirm a hypothesis with browser evidence, not as a first-pass scan. Requires playwright-core (optional peer dependency).",
      inputSchema: {
        check: z.enum(["dom_xss", "open_redirect", "auth_bypass", "csrf"]).describe("Validation check to run"),
        target: z.string().describe("Target URL (use {{payload}} placeholder for dom_xss/open_redirect injection)"),
        payload: z.string().optional().describe("Payload to inject (defaults to an XSS marker for dom_xss)"),
      },
    },
    async ({ check, target, payload }) => {
      const result = await browserValidate(check as BrowserCheck, target, payload);
      return { content: [{ type: "text", text: JSON.stringify(result) }] };
    },
  );

  server.registerTool(
    "browser_agent",
    {
      title: "Browser automation agent (session)",
      description:
        "PHASE 12: drive a real headless-Chromium session. Ops: open, navigate, click, type, evaluate, screenshot, back, forward, get_cookie, set_cookie, plus detect_auth_form, diagnostics, close. Enables multi-step flows (login/MFA) and DOM issue detection. Requires playwright-core (optional peer dependency).",
      inputSchema: {
        op: z.enum(["open", "navigate", "click", "type", "evaluate", "screenshot", "back", "forward", "get_cookie", "set_cookie", "detect_auth_form", "diagnostics", "close"]),
        args: z.array(z.string()).optional().describe("Positional args (url, selector, text, js, cookie name/value, screenshot path)"),
      },
    },
    async ({ op, args }) => {
      if (op === "detect_auth_form") {
        const r = await detectAuthForm();
        return { content: [{ type: "text", text: JSON.stringify(r) }] };
      }
      if (op === "diagnostics") {
        return { content: [{ type: "text", text: JSON.stringify(browserDiagnostics()) }] };
      }
      if (op === "close") {
        await browserClose();
        return { content: [{ type: "text", text: JSON.stringify({ ok: true, detail: "session closed" }) }] };
      }
      const r = await browserAgent(op as BrowserOp, args ?? []);
      return { content: [{ type: "text", text: JSON.stringify(r) }] };
    },
  );

  server.registerTool(
    "taint_tree",
    {
      title: "Whole-tree taint scan",
      description:
        "EAGLE-EYE: run inter-procedural taint analysis across an entire source tree.",
      inputSchema: {
        path: z.string().describe("Source directory path"),
        max_files: z.number().int().optional().describe("Max files (default 2000)"),
      },
    },
    async ({ path, max_files }) => {
      const results = taintTree(path, max_files ?? 2000);
      const totalFindings = results.reduce((n, r) => n + r.findings.length, 0);
      const totalSuppressed = results.reduce((n, r) => n + r.suppressed, 0);
      const taintedSinks = [...new Set(results.flatMap((r) => r.findings.map((f) => f.sink)))];
      const guidance = nextSteps({
        tier: "eagle-eye",
        hasFindings: totalFindings > 0,
        sanitizedCount: totalSuppressed,
        taintedSinks,
      });
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            files_analyzed: results.length,
            total_findings: totalFindings,
            total_suppressed: totalSuppressed,
            findings: results.filter((r) => r.findings.length > 0).map((r) => ({ file: r.file, findings: r.findings })),
            next_steps: guidance,
          }),
        }],
      };
    },
  );

  // -------------------------------------------------------------------------
  // UNIVERSAL TAINT (multi-language)
  // -------------------------------------------------------------------------

  server.registerTool(
    "list_languages",
    {
      title: "List supported taint languages",
      description:
        "EAGLE-EYE: list languages supported by the universal taint engine. " +
        "USE WHEN: you need to know whether taint_file can analyze a given source file, or before choosing taint_scan (PHP AST) vs taint_file (multi-language).",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify({ languages: listLanguages() }) }] };
    },
  );

  server.registerTool(
    "taint_file",
    {
      title: "Universal multi-language taint scan",
      description:
        "EAGLE-EYE: language-agnostic taint analysis. Auto-detects PHP/JS/TS/Python/Java by extension and tracks attacker-controlled input to dangerous sinks, with sanitizer awareness. " +
        "USE WHEN: you have a source file and need to know whether a dangerous sink (SQL/command/code-exec/file/redirect/XSS) is actually REACHABLE by user input. " +
        "NEXT: if a tainted sink is found, it is a HYPOTHESIS — validate it live with strike_verify (marker + negative control) before reporting; or record it with finding_create.",
      inputSchema: {
        path: z.string().describe("Source file path (extension determines language)"),
        code: z.string().optional().describe("Raw source code (overrides file read)"),
      },
    },
    async ({ path, code }) => {
      const lang = detectLanguage(path);
      if (!lang) {
        return { content: [{ type: "text", text: JSON.stringify({ file: path, language: "unknown", error: "no adapter for this extension; supported: " + listLanguages().map((l) => l.extensions.join("/")).join(", ") }) }] };
      }
      let src = code;
      if (!src) {
        const { readFileSync } = await import("node:fs");
        try { src = readFileSync(path, "utf8"); } catch { return { content: [{ type: "text", text: JSON.stringify({ file: path, error: "unreadable" }) }] }; }
      }
      const r = analyzeTaintUniversal(src, path);
      const taintedSinks = [...new Set(r.findings.map((f) => f.sink))];
      const guidance = nextSteps({
        tier: "eagle-eye",
        hasFindings: r.findings.length > 0,
        sanitizedCount: r.suppressed,
        taintedSinks,
      });
      return { content: [{ type: "text", text: JSON.stringify({ ...r, next_steps: guidance }) }] };
    },
  );

  // -------------------------------------------------------------------------
  // PHASE 4: CVSS + DEDUP + REPORT
  // -------------------------------------------------------------------------

  server.registerTool(
    "cvss_score",
    {
      title: "Compute CVSS v3.1 base score",
      description:
        "CVSS: compute a deterministic CVSS v3.1 base score + vector + severity from metric values (AV/AC/PR/UI/S/C/I/A). Self-computed, not read from NVD.",
      inputSchema: {
        AV: z.string().optional().describe("Attack Vector: N/A/L/P"),
        AC: z.string().optional().describe("Attack Complexity: L/H"),
        PR: z.string().optional().describe("Privileges Required: N/L/H"),
        UI: z.string().optional().describe("User Interaction: N/R"),
        S: z.string().optional().describe("Scope: U/C"),
        C: z.string().optional().describe("Confidentiality: H/L/N"),
        I: z.string().optional().describe("Integrity: H/L/N"),
        A: z.string().optional().describe("Availability: H/L/N"),
      },
    },
    async (input) => {
      return { content: [{ type: "text", text: JSON.stringify(cvssAssess(input as CvssInput)) }] };
    },
  );

  server.registerTool(
    "dedup_findings",
    {
      title: "Deduplicate findings by root cause",
      description:
        "FINDINGS: collapse a list of findings that share a root cause (sink type + source type + CWE) into one group per root cause.",
      inputSchema: {
        findings: z.string().describe("JSON array of Finding objects"),
      },
    },
    async ({ findings }) => {
      let list: Finding[];
      try { list = JSON.parse(findings); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid JSON" }) }] }; }
      const groups = dedupFindings(list);
      const unique = uniqueFindings(list);
      return { content: [{ type: "text", text: JSON.stringify({ groups: groups.map((g) => ({ signature: g.signature, count: g.count, representative: g.representative.id })), unique_findings: unique.map((f) => f.id) }) }] };
    },
  );

  server.registerTool(
    "generate_report",
    {
      title: "Generate a reproducible report",
      description:
        "REPORT: the FINAL deliverable — emit a deterministic HackerOne-grade markdown (or JSON) report from your confirmed Findings: executive summary + summary table + per-finding description/root-cause/steps-to-reproduce/impact/remediation/references + CVSS vector + recommendations + appendix. Call this at the END of every engagement instead of hand-writing a surface/recon map. Reproducible: same findings -> byte-identical output.",
      inputSchema: {
        findings: z.string().describe("JSON array of Finding objects"),
        format: z.enum(["markdown", "json"]).optional().describe("Report format"),
        title: z.string().optional().describe("Report title"),
        scope: z.string().optional().describe("Scope description (also the per-scope directory slug in per_finding mode)"),
        mode: z.enum(["aggregate", "per_finding"]).optional().describe("aggregate (single report, default) / per_finding (one HackerOne-grade report PER finding into a per-scope directory)"),
      },
    },
    async ({ findings, format, title, scope, mode }) => {
      let list: Finding[];
      try { list = JSON.parse(findings); } catch { return { content: [{ type: "text", text: JSON.stringify({ error: "invalid JSON" }) }] }; }
      const fmt = format ?? "markdown";
      // Finalize the campaign at report time: the server clock closes the
      // coverage signals the exposure score is gated on, and the report carries
      // the score + coverage/limitations section.
      const coverage = _finalizeCampaign();
      const opts = { title, scope, version: VERSION, coverage };
      const closedCheckpoints = _completeCheckpointsFor({ scope, findings: list });
      if (mode === "per_finding") {
        const layout = perFindingReports(list, opts);
        const open = _openCount();
        const gate = open > 0 ? `\n⚠ PROOF-OBLIGATION GATE: ${open} open obligation(s) remain. Discharge them before declaring complete.` : "";
        return { content: [{ type: "text", text: JSON.stringify({ ...layout, checkpoints_closed: closedCheckpoints, note: "One HackerOne-grade report per finding, under a per-scope directory (findings/ + SUMMARY.md + metadata.json)." + gate }) }] };
      }
      const out = fmt === "json" ? reportJson(list, opts) : reportMarkdown(list, opts);
      // Persist to the reports dir — an engagement must produce an on-disk .md/.json deliverable.
      const saved = saveReport(out, { title, scope, version: VERSION, format: fmt });
      // PROOF-OBLIGATION GATE: an engagement is NOT complete while open proof debt remains.
      const open = _openCount();
      const gate = open > 0
        ? `\n\n⚠ PROOF-OBLIGATION GATE: ${open} open obligation(s) remain unverified. Discharge them (next_obligation -> strike_verify -> discharge_obligation) before declaring the engagement complete.\n`
        : "";
      const ckNote = closedCheckpoints.length ? `\n(checkpoint closed for resume: ${closedCheckpoints.join(", ")} — the next run_engagement on this target starts fresh)\n` : "";
      return { content: [{ type: "text", text: `Report saved to: ${saved.path}\n${ckNote}\n${out}${gate}` }] };
    },
  );

  server.registerTool(
    "run_benchmark",
    {
      title: "Run the benchmark suite",
      description:
        "BENCHMARK: run the labelled corpus and report detection rate, false-positive rate, and precision. The quality metric, not the tool count.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(runBenchmark()) }] };
    },
  );

  server.registerTool(
    "coverage_matrix",
    {
      title: "Report coverage matrix",
      description:
        "BENCHMARK: enumerate language × sink-class coverage (which languages detect which sink types), plus the coverage ratio.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(coverageMatrix()) }] };
    },
  );

  server.registerTool(
    "run_enterprise_benchmark",
    {
      title: "Run the enterprise (framework-style) benchmark",
      description:
        "BENCHMARK: run the deterministic detectors (taint + route-confusion + complex-bugs) against realistic framework fixtures (Laravel/Express/Django/Spring + batch-route + complex-bugs) and report per-fixture recall.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(runEnterpriseBenchmark()) }] };
    },
  );

  server.registerTool(
    "check_update",
    {
      title: "Check for a newer blitzstrike version",
      description:
        "UPDATE: query the npm registry for the latest blitzstrike version. Tells a driving agent whether the package or the data cache is stale.",
      inputSchema: {},
    },
    async () => {
      const latest = await checkLatestVersion();
      return { content: [{ type: "text", text: JSON.stringify({ latest, note: "package updates via `npx blitzstrike` (always-latest) or `npm i -g blitzstrike@latest`; heavy data via `blitzstrike sync-data`" }) }] };
    },
  );

  return server;
}

export async function serve(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
