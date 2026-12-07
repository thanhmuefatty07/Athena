import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const DEFAULT_CHROME_BIN =
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
export const DEFAULT_AGENT_BROWSER =
  '/tmp/athena_gap_bench/browser_e2e/target/release/agent-browser';
export const DEFAULT_CDM_MCP =
  '/tmp/athena_gap_bench/browser_e2e/cdm/node_modules/.bin/chrome-devtools-mcp';

export const VIEWPORTS = [
  { name: '375x812', cssWidth: 375, cssHeight: 812, dpr: 1, pixelWidth: 375, pixelHeight: 812 },
  { name: '768x1024', cssWidth: 768, cssHeight: 1024, dpr: 1, pixelWidth: 768, pixelHeight: 1024 },
  { name: '1440x900', cssWidth: 1440, cssHeight: 900, dpr: 1, pixelWidth: 1440, pixelHeight: 900 },
  { name: '2880x1800', cssWidth: 1440, cssHeight: 900, dpr: 2, pixelWidth: 2880, pixelHeight: 1800 },
];

export const THEMES = ['light', 'dark'];

export function resolveBinaries(overrides = {}) {
  return {
    chromeBin: overrides.chromeBin || process.env.ATHENA_CHROME_BIN || DEFAULT_CHROME_BIN,
    agentBrowser:
      overrides.agentBrowser || process.env.ATHENA_AGENT_BROWSER || DEFAULT_AGENT_BROWSER,
    cdmMcp: overrides.cdmMcp || process.env.ATHENA_CDM_MCP || DEFAULT_CDM_MCP,
  };
}

function parseSnapshotLine(line) {
  const trimmed = line.trim().replace(/^-\s*/, '');
  if (!trimmed) return null;

  // Match optional [attr1, attr2=val, ref=e1] suffix.
  let body = trimmed;
  let attrsRaw = '';
  const bracketIdx = trimmed.lastIndexOf('[');
  if (bracketIdx !== -1 && trimmed.endsWith(']')) {
    body = trimmed.slice(0, bracketIdx).trim();
    attrsRaw = trimmed.slice(bracketIdx + 1, -1).trim();
  }

  let uid = '';
  const stateTokens = [];
  if (attrsRaw) {
    // Split on comma outside quotes
    const parts = attrsRaw.match(/(?:[^,"]|"[^"]*")+/g) || [];
    for (const part of parts) {
      const tok = part.trim();
      if (!tok) continue;
      if (tok.startsWith('ref=')) {
        uid = tok.slice(4).trim();
      } else {
        stateTokens.push(tok);
      }
    }
  }

  if (!uid) return null;

  // Extract role and optional quoted name: e.g. button "Click Me" or heading "Hello"
  const quoteMatch = body.match(/^([^\s":]+)\s+"((?:\\.|[^"])*)"(.*)$/);
  let role = '';
  let name = '';
  if (quoteMatch) {
    role = quoteMatch[1];
    name = quoteMatch[2].replace(/\\"/g, '"');
  } else {
    const colonIdx = body.indexOf(':');
    if (colonIdx !== -1) {
      role = body.slice(0, colonIdx).trim();
      name = body.slice(colonIdx + 1).trim();
    } else {
      const spaceIdx = body.indexOf(' ');
      if (spaceIdx !== -1) {
        role = body.slice(0, spaceIdx).trim();
        name = body.slice(spaceIdx + 1).trim();
      } else {
        role = body;
      }
    }
  }

  return {
    uid,
    role,
    name,
    state: stateTokens.join(','),
  };
}

/**
 * Computes a compact `{uid, role, name, state}` JSON table from raw `agent-browser snapshot`
 * output (either `--json` envelope or raw snapshot tree text) and measures character reduction %.
 */
export function projectCompactUid(rawSnapshotInput, rawBaselineOverride = null) {
  const rawString =
    typeof rawSnapshotInput === 'string'
      ? rawSnapshotInput
      : JSON.stringify(rawSnapshotInput);

  let parsed = null;
  if (typeof rawSnapshotInput === 'string') {
    try {
      parsed = JSON.parse(rawSnapshotInput);
    } catch {
      parsed = null;
    }
  } else if (rawSnapshotInput && typeof rawSnapshotInput === 'object') {
    parsed = rawSnapshotInput;
  }

  const snapshotTree =
    parsed?.data?.snapshot ??
    parsed?.snapshot ??
    (typeof rawSnapshotInput === 'string' ? rawSnapshotInput : '');
  const refsMap = parsed?.data?.refs ?? parsed?.refs ?? {};

  const entries = [];
  const seenUids = new Set();

  for (const line of String(snapshotTree).split(/\r?\n/)) {
    const item = parseSnapshotLine(line);
    if (!item) continue;
    seenUids.add(item.uid);
    entries.push(item);
  }

  for (const [uid, meta] of Object.entries(refsMap)) {
    if (seenUids.has(uid) || !meta || typeof meta !== 'object') continue;
    seenUids.add(uid);
    entries.push({
      uid,
      role: String(meta.role || ''),
      name: String(meta.name || ''),
      state: String(meta.state || ''),
    });
  }

  const compactJson = JSON.stringify(entries);
  const rawBaseline =
    typeof rawBaselineOverride === 'string' ? rawBaselineOverride : rawString;
  const rawChars = rawBaseline.length;
  const compactChars = compactJson.length;
  const reductionPct =
    rawChars > 0
      ? Number((((rawChars - compactChars) / rawChars) * 100).toFixed(2))
      : 0;

  return {
    entries,
    compact_json: compactJson,
    raw_chars: rawChars,
    compact_chars: compactChars,
    reduction_pct: reductionPct,
    meets_target_18pct: reductionPct >= 18.0,
  };
}

export async function listProcesses() {
  try {
    const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,ppid=,command='], {
      encoding: 'utf8',
      timeout: 5000,
    });
    const map = new Map();
    for (const line of stdout.split(/\r?\n/)) {
      const match = line.match(/^\s*(\d+)\s+(\d+)\s+(.*)$/);
      if (!match) continue;
      const pid = Number(match[1]);
      const ppid = Number(match[2]);
      const command = match[3];
      if (Number.isFinite(pid) && pid > 0) {
        map.set(pid, { pid, ppid, command });
      }
    }
    return map;
  } catch {
    return new Map();
  }
}

export function findSpawnedProcessIds(beforeMap, afterMap, trackedRootPids, markers) {
  const spawned = new Set();
  const rootSet = new Set(trackedRootPids.filter((p) => Number.isFinite(p) && p > 0));

  for (const [pid, proc] of afterMap.entries()) {
    if (beforeMap.has(pid)) continue;
    const cmd = proc.command || '';
    if (markers.some((m) => m && cmd.includes(m))) {
      spawned.add(pid);
    }
  }

  // Expand descendants of trackedRootPids or already-identified spawned PIDs (only if !beforeMap.has(pid))
  let changed = true;
  while (changed) {
    changed = false;
    for (const [pid, proc] of afterMap.entries()) {
      if (beforeMap.has(pid) || spawned.has(pid)) continue;
      if (rootSet.has(proc.ppid) || spawned.has(proc.ppid)) {
        spawned.add(pid);
        changed = true;
      }
    }
  }

  for (const rootPid of rootSet) {
    if (afterMap.has(rootPid) && !beforeMap.has(rootPid)) {
      spawned.add(rootPid);
    }
  }

  return [...spawned].sort((a, b) => a - b);
}

async function sleep(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function terminatePidsCleanly(pids) {
  for (const pid of pids) {
    if (!isPidAlive(pid)) continue;
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      // Already exited
    }
  }
  await sleep(300);
  for (const pid of pids) {
    if (!isPidAlive(pid)) continue;
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already exited
    }
  }
  await sleep(100);
}

function parseLighthouseText(text) {
  const categories = {};
  const catRegex = /^-\s+([^:]+):\s+(\d+)\s+\(([^)]+)\)/gm;
  let match;
  while ((match = catRegex.exec(text)) !== null) {
    categories[match[3].trim()] = Number(match[2]);
  }
  const passedMatch = text.match(/Passed:\s+(\d+)/);
  const failedMatch = text.match(/Failed:\s+(\d+)/);
  const timingMatch = text.match(/Total timing:\s+([\d.]+)ms/);
  return {
    categories,
    passed: passedMatch ? Number(passedMatch[1]) : 0,
    failed: failedMatch ? Number(failedMatch[1]) : 0,
    timing_ms: timingMatch ? Number(timingMatch[1]) : null,
  };
}

export async function runMilestoneLighthouse({
  url,
  outDir,
  chromeBin,
  cdmMcp,
  userDataDir,
  timeoutMs = 45000,
}) {
  const lhDir = path.join(outDir, 'lighthouse');
  fs.mkdirSync(lhDir, { recursive: true });

  const cdmArgs = [
    '--headless',
    '--executablePath',
    chromeBin,
    ...(userDataDir ? ['--userDataDir', userDataDir] : ['--isolated']),
    '--no-usage-statistics',
    '--no-performance-crux',
    '--workspace',
    lhDir,
  ];
  const child = spawn(
    cdmMcp,
    cdmArgs,
    {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS: '1',
      },
    },
  );

  let stdoutBuf = '';
  let stderrBuf = '';
  const pending = new Map();
  let nextId = 1;

  child.stdout.on('data', (chunk) => {
    stdoutBuf += chunk.toString('utf8');
    let idx;
    while ((idx = stdoutBuf.indexOf('\n')) >= 0) {
      const line = stdoutBuf.slice(0, idx).trim();
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if (msg.id !== undefined && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(`MCP error ${msg.error.code}: ${msg.error.message}`));
        } else {
          entry.resolve(msg.result);
        }
      }
    }
  });

  child.stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString('utf8');
  });

  child.on('exit', (code, signal) => {
    if (pending.size > 0) {
      const err = new Error(
        `chrome-devtools-mcp exited early (code=${code}, signal=${signal}): ${stderrBuf.trim()}`,
      );
      for (const entry of pending.values()) {
        entry.reject(err);
      }
      pending.clear();
    }
  });

  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`chrome-devtools-mcp timeout waiting for ${method}`));
      }, timeoutMs);
      pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  try {
    const initResult = await rpc('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'athena-qa-driver', version: '0.1.0' },
    });
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`,
    );

    const pagesRes = await rpc('tools/call', { name: 'list_pages', arguments: {} });
    const pagesText = (pagesRes?.content || []).map((c) => c.text || '').join('\n');
    const pageMatch = pagesText.match(/(\d+):/);
    const pageId = pageMatch ? Number(pageMatch[1]) : 1;

    await rpc('tools/call', {
      name: 'navigate_page',
      arguments: { pageId, type: 'url', url },
    });

    const lhRes = await rpc('tools/call', {
      name: 'lighthouse_audit',
      arguments: {
        pageId,
        mode: 'navigation',
        device: 'desktop',
        outputDirPath: lhDir,
      },
    });
    const lhText = (lhRes?.content || []).map((c) => c.text || '').join('\n');
    const parsed = parseLighthouseText(lhText);

    return {
      pid: child.pid ?? null,
      server_info: initResult?.serverInfo || null,
      is_error: Boolean(lhRes?.isError),
      ...parsed,
      report_dir: lhDir,
      raw_text: lhText,
    };
  } finally {
    try {
      child.stdin.end();
    } catch {
      // ignore
    }
    if (child.pid && isPidAlive(child.pid)) {
      child.kill('SIGTERM');
      await sleep(300);
      if (isPidAlive(child.pid)) {
        child.kill('SIGKILL');
      }
    }
    if (stderrBuf.length === -1) {
      // keep stderrBuf referenced without noise
    }
  }
}

export async function capturePage(options) {
  const {
    url,
    outDir,
    milestoneLighthouse = false,
    chromeBin: chromeOverride,
    agentBrowser: abOverride,
    cdmMcp: cdmOverride,
    timeoutMs = 30000,
  } = options;

  if (!url) {
    throw new Error('capturePage requires `url`');
  }
  const resolvedOutDir = path.resolve(
    outDir || path.join(os.tmpdir(), `athena-qa-${process.pid}-${Date.now()}`),
  );
  fs.mkdirSync(resolvedOutDir, { recursive: true });

  const bins = resolveBinaries({
    chromeBin: chromeOverride,
    agentBrowser: abOverride,
    cdmMcp: cdmOverride,
  });

  const shiftsSource = fs.readFileSync(new URL('./shifts.cjs', import.meta.url), 'utf8');
  const sessionId = `athena_qa_${process.pid}_${Date.now()}`;
  const abProfileDir = path.join(os.tmpdir(), `athena-qa-ab-prof-${sessionId}`);
  const cdmProfileDir = path.join(os.tmpdir(), `athena-qa-cdm-prof-${sessionId}`);
  fs.mkdirSync(abProfileDir, { recursive: true });

  const baselinePids = await listProcesses();
  const trackedChildPids = [];
  const startMs = Date.now();

  const runAb = async (args) => {
    const { stdout } = await execFileAsync(
      bins.agentBrowser,
      ['--session', sessionId, ...args],
      {
        encoding: 'utf8',
        timeout: timeoutMs,
      },
    );
    return stdout;
  };

  let abClosed = false;
  let screenshots = [];
  let a11y = null;
  let shiftsDesktop = null;
  let shifts375 = null;
  let consoleMessages = [];
  let pageErrors = [];
  let uidProjection = null;
  let lighthouse = null;
  let captureError = null;

  try {
    await runAb([
      '--executable-path',
      bins.chromeBin,
      '--profile',
      abProfileDir,
      'open',
      url,
    ]);
    await runAb(['wait', '150']);

    // Collect full & interactive accessibility snapshots first
    const rawFullSnapshot = (await runAb(['snapshot', '--json'])).trim();
    const rawInteractiveSnapshot = (await runAb(['snapshot', '-i', '--json'])).trim();
    uidProjection = projectCompactUid(rawInteractiveSnapshot, rawFullSnapshot);
    const interactiveProjection = projectCompactUid(
      rawInteractiveSnapshot,
      rawInteractiveSnapshot,
    );
    uidProjection.raw_interactive_json_chars = interactiveProjection.raw_chars;
    uidProjection.reduction_vs_interactive_pct = interactiveProjection.reduction_pct;

    // Collect embedded axe-core a11y audit
    const a11yRaw = (await runAb(['a11y', '--json'])).trim();
    const a11yJson = JSON.parse(a11yRaw);
    const a11yData = a11yJson?.data || {};
    const violations = Array.isArray(a11yData.violations) ? a11yData.violations : [];
    const criticalSeriousCount = violations.filter(
      (v) => v.impact === 'critical' || v.impact === 'serious',
    ).length;
    a11y = {
      axe_version: a11yData.axeVersion || 'unknown',
      counts: a11yData.counts || { violations: violations.length },
      critical_serious_count: criticalSeriousCount,
      violations,
    };

    // Collect baseline desktop CLS/overflow via shifts.cjs
    const shiftsDesktopRaw = (await runAb(['eval', '--json', shiftsSource])).trim();
    shiftsDesktop = JSON.parse(shiftsDesktopRaw)?.data?.result || null;

    // Capture 4 viewports x Light & Dark = 8 PNGs
    for (const vp of VIEWPORTS) {
      for (const theme of THEMES) {
        await runAb([
          'set',
          'viewport',
          String(vp.cssWidth),
          String(vp.cssHeight),
          String(vp.dpr),
        ]);
        await runAb(['set', 'media', theme]);
        await runAb(['wait', '80']);

        const fileName = `${vp.name}-${theme}.png`;
        const filePath = path.join(resolvedOutDir, fileName);
        await runAb(['screenshot', filePath]);

        const stat = fs.statSync(filePath);
        let pngWidth = vp.pixelWidth;
        let pngHeight = vp.pixelHeight;
        if (stat.size >= 24) {
          const hdr = fs.readFileSync(filePath).subarray(0, 24);
          pngWidth = hdr.readUInt32BE(16);
          pngHeight = hdr.readUInt32BE(20);
        }

        screenshots.push({
          viewport: vp.name,
          theme,
          css_width: vp.cssWidth,
          css_height: vp.cssHeight,
          dpr: vp.dpr,
          pixel_width: pngWidth,
          pixel_height: pngHeight,
          bytes: stat.size,
          path: filePath,
        });

        if (vp.name === '375x812' && theme === 'light') {
          const shifts375Raw = (await runAb(['eval', '--json', shiftsSource])).trim();
          shifts375 = JSON.parse(shifts375Raw)?.data?.result || null;
        }
      }
    }

    const errorsRaw = (await runAb(['errors', '--json'])).trim();
    pageErrors = JSON.parse(errorsRaw)?.data?.errors || [];

    const consoleRaw = (await runAb(['console', '--json'])).trim();
    const allConsole = JSON.parse(consoleRaw)?.data?.messages || [];
    consoleMessages = allConsole.filter(
      (m) => m && (m.type === 'error' || m.level === 'error'),
    );

    if (milestoneLighthouse) {
      fs.mkdirSync(cdmProfileDir, { recursive: true });
      lighthouse = await runMilestoneLighthouse({
        url,
        outDir: resolvedOutDir,
        chromeBin: bins.chromeBin,
        cdmMcp: bins.cdmMcp,
        userDataDir: cdmProfileDir,
        timeoutMs: Math.max(timeoutMs, 45000),
      });
      if (lighthouse?.pid) {
        trackedChildPids.push(lighthouse.pid);
      }
    }
  } catch (err) {
    captureError = err;
  } finally {
    try {
      await runAb(['close']);
      abClosed = true;
    } catch {
      abClosed = false;
    }
    await sleep(250);

    const markers = [sessionId, abProfileDir, cdmProfileDir];
    let postCloseMap = await listProcesses();
    let spawnedRemaining = findSpawnedProcessIds(
      baselinePids,
      postCloseMap,
      trackedChildPids,
      markers,
    );

    if (spawnedRemaining.length > 0) {
      await terminatePidsCleanly(spawnedRemaining);
      postCloseMap = await listProcesses();
      spawnedRemaining = findSpawnedProcessIds(
        baselinePids,
        postCloseMap,
        trackedChildPids,
        markers,
      );
    }

    fs.rmSync(abProfileDir, { recursive: true, force: true });
    fs.rmSync(cdmProfileDir, { recursive: true, force: true });

    const elapsedMs = Date.now() - startMs;

    if (!captureError) {
      const clsMax = Math.max(
        Number(shiftsDesktop?.cls || 0),
        Number(shifts375?.cls || 0),
      );
      const report = {
        success: true,
        url,
        out_dir: resolvedOutDir,
        elapsed_ms: elapsedMs,
        screenshots,
        screenshot_count: screenshots.length,
        a11y,
        shifts: {
          cls: Number(clsMax.toFixed(6)),
          cls_target: 0.05,
          cls_pass: clsMax <= 0.05,
          desktop: shiftsDesktop,
          mobile_375: shifts375,
          overflow_375px: shifts375
            ? {
                clientWidth: shifts375.clientWidth,
                scrollWidth: shifts375.scrollWidth,
                overflowPx: shifts375.overflowPx,
                hasOverflow: shifts375.hasOverflow,
                offenders: shifts375.offenders,
              }
            : null,
        },
        console_error_count: consoleMessages.length,
        console_errors: consoleMessages,
        page_error_count: pageErrors.length,
        page_errors: pageErrors,
        uid_projection: uidProjection,
        lighthouse,
        teardown: {
          agent_browser_closed: abClosed,
          baseline_pid_count: baselinePids.size,
          lingering_spawned_pids: spawnedRemaining,
          lingering_count: spawnedRemaining.length,
        },
      };

      const reportPath = path.join(resolvedOutDir, 'qa-report.json');
      fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
      report.report_path = reportPath;

      if (spawnedRemaining.length !== 0) {
        throw new Error(
          `Deterministic teardown failed: lingering spawned PIDs ${spawnedRemaining.join(', ')}`,
        );
      }
      return report;
    }
  }

  throw captureError;
}

function parseCliArgs(argv) {
  const args = {
    url: '',
    outDir: '',
    milestoneLighthouse: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--url' && i + 1 < argv.length) {
      args.url = argv[++i];
    } else if ((arg === '--out' || arg === '--out-dir') && i + 1 < argv.length) {
      args.outDir = argv[++i];
    } else if (arg === '--milestone-lighthouse') {
      args.milestoneLighthouse = true;
    } else if (!arg.startsWith('--') && !args.url) {
      args.url = arg;
    }
  }
  return args;
}

const isCliEntry =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isCliEntry) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (!opts.url) {
    console.error(
      'Usage: node capture.mjs --url <http://...> [--out <dir>] [--milestone-lighthouse]',
    );
    process.exit(2);
  }
  const report = await capturePage(opts);
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}
