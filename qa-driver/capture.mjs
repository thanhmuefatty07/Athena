import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const CHROME_CANDIDATE_NAMES = [
  'google-chrome',
  'google-chrome-stable',
  'chromium',
  'chromium-browser',
];

export const CHROME_PLATFORM_CANDIDATES = [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
  '/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/local/bin/chromium',
  '/snap/bin/chromium',
];

function isExecutableFile(filePath) {
  if (!filePath || typeof filePath !== 'string') return false;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function discoverChromeBinary(override = '') {
  const explicit = override || process.env.ATHENA_CHROME_BIN || '';
  if (explicit && isExecutableFile(explicit)) {
    return explicit;
  }
  for (const cand of CHROME_PLATFORM_CANDIDATES) {
    if (isExecutableFile(cand)) return cand;
  }
  const pathEnv = process.env.PATH || '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    for (const name of CHROME_CANDIDATE_NAMES) {
      const full = path.join(dir, name);
      if (isExecutableFile(full)) return full;
    }
  }
  return null;
}

export const DEFAULT_CHROME_BIN = discoverChromeBinary() || '';
export const DEFAULT_AGENT_BROWSER = '';
export const DEFAULT_CDM_MCP = '';

export const VIEWPORTS = [
  { name: '375x812', cssWidth: 375, cssHeight: 812, dpr: 2, pixelWidth: 750, pixelHeight: 1624 },
  { name: '768x1024', cssWidth: 768, cssHeight: 1024, dpr: 2, pixelWidth: 1536, pixelHeight: 2048 },
  { name: '1280x800', cssWidth: 1280, cssHeight: 800, dpr: 2, pixelWidth: 2560, pixelHeight: 1600 },
  { name: '1440x900', cssWidth: 1440, cssHeight: 900, dpr: 2, pixelWidth: 2880, pixelHeight: 1800 },
];

export const THEMES = ['light', 'dark'];

export function resolveBinaries(overrides = {}) {
  const chromeBin = discoverChromeBinary(overrides.chromeBin || '');
  const agentBrowserRaw =
    overrides.agentBrowser || process.env.ATHENA_AGENT_BROWSER || DEFAULT_AGENT_BROWSER;
  const cdmMcpRaw = overrides.cdmMcp || process.env.ATHENA_CDM_MCP || DEFAULT_CDM_MCP;
  return {
    chromeBin: chromeBin || '',
    agentBrowser: isExecutableFile(agentBrowserRaw) ? agentBrowserRaw : '',
    cdmMcp: isExecutableFile(cdmMcpRaw) ? cdmMcpRaw : '',
  };
}

function parseSnapshotLine(line) {
  const trimmed = line.trim().replace(/^-\s*/, '');
  if (!trimmed) return null;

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
 * Computes a compact `{uid, role, name, state}` JSON table from raw snapshot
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
  if (!cdmMcp) {
    throw new Error('milestoneLighthouse requested, but ATHENA_CDM_MCP executable is not configured');
  }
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
  const child = spawn(cdmMcp, cdmArgs, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS: '1',
    },
  });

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
  }
}

const IN_PAGE_WCAG_A11Y_SCRIPT = `(() => {
  const violations = [];
  const byId = new Map();
  function addViolation(id, impact, description, target) {
    let entry = byId.get(id);
    if (!entry) {
      entry = { id, impact, description, nodes: [] };
      byId.set(id, entry);
      violations.push(entry);
    }
    entry.nodes.push({ target: [target] });
  }
  function selectorFor(el) {
    if (!el || !el.tagName) return 'unknown';
    let s = el.tagName.toLowerCase();
    if (el.id) s += '#' + el.id;
    const cls = typeof el.className === 'string' ? el.className.trim() : '';
    if (cls) s += '.' + cls.split(/\\s+/).slice(0, 2).join('.');
    return s;
  }
  function parseRgba(str) {
    if (!str) return null;
    const m = str.match(/rgba?\\(\\s*(\\d+(?:\\.\\d+)?)\\s*,\\s*(\\d+(?:\\.\\d+)?)\\s*,\\s*(\\d+(?:\\.\\d+)?)(?:\\s*,\\s*(\\d+(?:\\.\\d+)?))?\\s*\\)/i);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
  }
  function composite(fg, bg) {
    const a = fg[3];
    return [
      fg[0] * a + bg[0] * (1 - a),
      fg[1] * a + bg[1] * (1 - a),
      fg[2] * a + bg[2] * (1 - a),
      1,
    ];
  }
  function effectiveBg(el) {
    const layers = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const c = parseRgba(window.getComputedStyle(cur).backgroundColor);
      if (c && c[3] > 0) layers.push(c);
      cur = cur.parentElement;
    }
    let bg = [255, 255, 255, 1];
    for (let i = layers.length - 1; i >= 0; i -= 1) {
      bg = composite(layers[i], bg);
    }
    return bg;
  }
  function relLum(rgb) {
    const lin = (v) => {
      const s = v / 255;
      return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
  }
  function contrastRatio(fg, bg) {
    const l1 = relLum(fg);
    const l2 = relLum(bg);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }
  function accessibleName(el) {
    const aria = (el.getAttribute('aria-label') || '').trim();
    if (aria) return aria;
    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    if (labelledBy) {
      const txt = labelledBy.split(/\\s+/).map((id) => document.getElementById(id)?.textContent || '').join(' ').trim();
      if (txt) return txt;
    }
    const title = (el.getAttribute('title') || '').trim();
    if (title) return title;
    const text = (el.textContent || '').trim();
    if (text) return text;
    if (el.id) {
      const lbl = document.querySelector('label[for="' + el.id.replace(/"/g, '') + '"]');
      if (lbl && lbl.textContent && lbl.textContent.trim()) return lbl.textContent.trim();
    }
    if (el.closest && el.closest('label')) {
      const lblText = (el.closest('label').textContent || '').trim();
      if (lblText) return lblText;
    }
    return '';
  }

  if (!(document.documentElement.getAttribute('lang') || '').trim()) {
    addViolation('html-has-lang', 'serious', 'Document html element is missing a lang attribute', 'html');
  }
  if (!(document.title || '').trim()) {
    addViolation('document-title', 'serious', 'Document is missing a non-empty <title>', 'head');
  }
  for (const btn of document.querySelectorAll('button')) {
    if (!accessibleName(btn)) {
      addViolation('button-name', 'critical', 'Button lacks an accessible name', selectorFor(btn));
    }
  }
  for (const a of document.querySelectorAll('a[href]')) {
    if (!accessibleName(a)) {
      addViolation('link-name', 'serious', 'Link lacks an accessible name', selectorFor(a));
    }
  }
  for (const img of document.querySelectorAll('img')) {
    if (!img.hasAttribute('alt')) {
      addViolation('image-alt', 'critical', 'Image element is missing alt attribute', selectorFor(img));
    }
  }
  for (const inp of document.querySelectorAll('input:not([type="hidden"]), select, textarea')) {
    if (!accessibleName(inp)) {
      addViolation('label', 'critical', 'Form control lacks an accessible label', selectorFor(inp));
    }
  }
  const headings = Array.from(document.querySelectorAll('h1,h2,h3,h4,h5,h6')).map((h) => ({
    el: h,
    level: Number(h.tagName.slice(1)),
  }));
  for (let i = 1; i < headings.length; i += 1) {
    if (headings[i].level - headings[i - 1].level > 1) {
      addViolation('heading-order', 'serious', 'Heading level skipped', selectorFor(headings[i].el));
    }
  }
  for (const el of document.querySelectorAll('*')) {
    if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'META', 'LINK', 'HEAD', 'TITLE'].includes(el.tagName)) continue;
    let hasDirectText = false;
    for (const node of el.childNodes) {
      if (node.nodeType === 3 && (node.textContent || '').trim().length > 0) {
        hasDirectText = true;
        break;
      }
    }
    if (!hasDirectText) continue;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const fgRaw = parseRgba(style.color);
    if (!fgRaw) continue;
    const bg = effectiveBg(el);
    const fg = fgRaw[3] < 1 ? composite(fgRaw, bg) : fgRaw;
    const fontSize = parseFloat(style.fontSize) || 16;
    const fontWeight = parseInt(style.fontWeight, 10) || 400;
    const isLarge = fontSize >= 24 || (fontSize >= 18.66 && fontWeight >= 700);
    const minRatio = isLarge ? 3.0 : 4.5;
    const ratio = contrastRatio(fg, bg);
    if (ratio < minRatio) {
      addViolation(
        'color-contrast',
        'serious',
        'Text contrast ' + ratio.toFixed(2) + ':1 below WCAG AA ' + minRatio.toFixed(1) + ':1',
        selectorFor(el),
      );
    }
  }
  return {
    axeVersion: 'native-cdp-wcag21',
    counts: { violations: violations.length },
    violations,
  };
})()`;

const INTERACTIVE_AX_ROLES = new Set([
  'button',
  'link',
  'textbox',
  'searchbox',
  'checkbox',
  'radio',
  'combobox',
  'listbox',
  'menuitem',
  'option',
  'tab',
  'switch',
  'slider',
  'spinbutton',
  'heading',
  'navigation',
  'main',
]);

async function createCdpClient(wsUrl, timeoutMs) {
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`CDP WebSocket connect timeout: ${wsUrl}`)), timeoutMs);
    ws.addEventListener('open', () => {
      clearTimeout(timer);
      resolve();
    });
    ws.addEventListener('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`CDP WebSocket error: ${err?.message || 'connection failed'}`));
    });
  });

  let nextId = 1;
  const pending = new Map();
  const listeners = new Map();

  ws.addEventListener('message', (evt) => {
    let msg;
    try {
      msg = JSON.parse(String(evt.data));
    } catch {
      return;
    }
    if (msg.id !== undefined && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) {
        entry.reject(new Error(`CDP ${entry.method} error ${msg.error.code}: ${msg.error.message}`));
      } else {
        entry.resolve(msg.result || {});
      }
      return;
    }
    if (msg.method && listeners.has(msg.method)) {
      for (const fn of listeners.get(msg.method)) {
        try {
          fn(msg.params || {});
        } catch {
          // ignore listener errors
        }
      }
    }
  });

  ws.addEventListener('close', () => {
    for (const entry of pending.values()) {
      entry.reject(new Error('CDP WebSocket closed unexpectedly'));
    }
    pending.clear();
  });

  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP timeout waiting for ${method}`));
      }, timeoutMs);
      pending.set(id, {
        method,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      ws.send(JSON.stringify({ id, method, params }));
    });

  const on = (method, fn) => {
    if (!listeners.has(method)) listeners.set(method, []);
    listeners.get(method).push(fn);
  };

  const once = (method, waitMs) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`CDP timeout waiting for event ${method}`)), waitMs);
      const handler = (params) => {
        clearTimeout(timer);
        const list = listeners.get(method);
        if (list) {
          const idx = list.indexOf(handler);
          if (idx !== -1) list.splice(idx, 1);
        }
        resolve(params);
      };
      on(method, handler);
    });

  const close = () => {
    try {
      ws.close();
    } catch {
      // ignore
    }
  };

  return { send, on, once, close };
}

async function launchChromeForCdp(chromeBin, profileDir, timeoutMs, trackedChildPids = [], proxyServer = '') {
  const args = [
    '--headless=new',
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--disable-background-networking',
    '--disable-sync',
    '--metrics-recording-only',
    '--mute-audio',
    '--hide-scrollbars',
    `--user-data-dir=${profileDir}`,
    ...(proxyServer
      ? [
          `--proxy-server=http://${proxyServer}`,
          '--proxy-bypass-list=<-loopback>',
          '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
          '--disable-quic',
          '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        ]
      : []),
    ...(process.platform === 'linux' && process.env.ATHENA_CHROME_NO_SANDBOX === '1'
      ? ['--no-sandbox', '--disable-setuid-sandbox']
      : []),
    'about:blank',
  ];

  const child = spawn(chromeBin, args, {
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  if (child.pid) trackedChildPids.push(child.pid);

  try {
  let stderrBuf = '';
  const browserWsUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chrome DevTools endpoint: ${stderrBuf.trim()}`));
    }, timeoutMs);

    const onData = (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        child.stderr.off('data', onData);
        resolve(m[1]);
      }
    };
    child.stderr.on('data', onData);
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited before DevTools ready (code=${code}, signal=${signal}): ${stderrBuf.trim()}`));
    });
  });

  const wsParsed = new URL(browserWsUrl);
  const httpBase = `http://${wsParsed.host}`;
  let pageWsUrl = '';
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const resp = await fetch(`${httpBase}/json/list`);
    if (resp.ok) {
      const targets = await resp.json();
      const pageTarget = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (pageTarget) {
        pageWsUrl = pageTarget.webSocketDebuggerUrl;
        break;
      }
    }
    await sleep(50);
  }
  if (!pageWsUrl) {
    const created = await fetch(`${httpBase}/json/new?about:blank`, { method: 'PUT' });
    const target = await created.json();
    pageWsUrl = target.webSocketDebuggerUrl;
  }
  if (!pageWsUrl) {
    throw new Error('Failed to locate CDP page target WebSocket URL');
  }

  return { child, browserWsUrl, pageWsUrl };
  } catch (err) {
    if (child.pid && isPidAlive(child.pid)) {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
    throw err;
  }
}

function buildAxProjection(axNodes) {
  const refs = {};
  const lines = [];
  let seq = 1;
  for (const node of axNodes || []) {
    if (node.ignored) continue;
    const role = String(node.role?.value || '').toLowerCase();
    if (!INTERACTIVE_AX_ROLES.has(role)) continue;
    const name = String(node.name?.value || '').trim();
    const uid = `e${seq++}`;
    const stateTokens = [];
    for (const prop of node.properties || []) {
      if (prop.value?.value === true && prop.name) {
        stateTokens.push(String(prop.name));
      }
    }
    refs[uid] = { role, name, state: stateTokens.join(',') };
    const safeName = name.replace(/"/g, '\\"');
    const attrs = [...stateTokens, `ref=${uid}`].join(', ');
    lines.push(`- ${role} "${safeName}" [${attrs}]`);
  }
  const interactiveEnvelope = JSON.stringify({
    data: { snapshot: lines.join('\n'), refs },
  });
  const rawFullAx = JSON.stringify({ nodes: axNodes || [] });
  const proj = projectCompactUid(interactiveEnvelope, rawFullAx);
  const interProj = projectCompactUid(interactiveEnvelope, interactiveEnvelope);
  proj.raw_interactive_json_chars = interProj.raw_chars;
  proj.reduction_vs_interactive_pct = interProj.reduction_pct;
  return proj;
}

async function captureViaNativeCdp({
  url,
  resolvedOutDir,
  chromeBin,
  profileDir,
  shiftsSource,
  timeoutMs,
  trackedChildPids,
  proxyServer = '',
}) {
  const { child, pageWsUrl } = await launchChromeForCdp(
    chromeBin,
    profileDir,
    timeoutMs,
    trackedChildPids,
    proxyServer,
  );

  let cdp = null;
  const consoleMessages = [];
  const pageErrors = [];
  const screenshots = [];

  try {
    cdp = await createCdpClient(pageWsUrl, timeoutMs);
    cdp.on('Runtime.consoleAPICalled', (params) => {
    if (params.type === 'error') {
      const text = (params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
      consoleMessages.push({ type: 'error', text });
    }
  });
  cdp.on('Runtime.exceptionThrown', (params) => {
    const desc =
      params.exceptionDetails?.exception?.description ||
      params.exceptionDetails?.text ||
      'Uncaught exception';
    pageErrors.push({ message: desc });
  });

    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Accessibility.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });

    const loadPromise = cdp.once('Page.loadEventFired', timeoutMs);
    await cdp.send('Page.navigate', { url });
    await loadPromise;
    await sleep(150);

    const axRes = await cdp.send('Accessibility.getFullAXTree');
    const uidProjection = buildAxProjection(axRes.nodes || []);

    const a11yEval = await cdp.send('Runtime.evaluate', {
      expression: IN_PAGE_WCAG_A11Y_SCRIPT,
      returnByValue: true,
    });
    const a11yData = a11yEval?.result?.value || {};
    const violations = Array.isArray(a11yData.violations) ? a11yData.violations : [];
    const criticalSeriousCount = violations.filter(
      (v) => v.impact === 'critical' || v.impact === 'serious',
    ).length;
    const a11y = {
      axe_version: a11yData.axeVersion || 'native-cdp-wcag21',
      counts: a11yData.counts || { violations: violations.length },
      critical_serious_count: criticalSeriousCount,
      violations,
    };

    const shiftsDesktopEval = await cdp.send('Runtime.evaluate', {
      expression: shiftsSource,
      awaitPromise: true,
      returnByValue: true,
    });
    const shiftsDesktop = shiftsDesktopEval?.result?.value || null;
    let shifts375 = null;
  let shiftsMatrix = [];

    for (const vp of VIEWPORTS) {
      for (const theme of THEMES) {
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: vp.cssWidth,
          height: vp.cssHeight,
          deviceScaleFactor: vp.dpr,
          mobile: vp.cssWidth <= 768,
        });
        await cdp.send('Emulation.setEmulatedMedia', {
          features: [{ name: 'prefers-color-scheme', value: theme }],
        });
        await sleep(80);

        const shotRes = await cdp.send('Page.captureScreenshot', { format: 'png' });
        const pngBuf = Buffer.from(shotRes.data || '', 'base64');
        const fileName = `${vp.name}-${theme}.png`;
        const filePath = path.join(resolvedOutDir, fileName);
        fs.writeFileSync(filePath, pngBuf);

        let pngWidth = vp.pixelWidth;
        let pngHeight = vp.pixelHeight;
        if (pngBuf.length >= 24) {
          pngWidth = pngBuf.readUInt32BE(16);
          pngHeight = pngBuf.readUInt32BE(20);
        }

        screenshots.push({
          viewport: vp.name,
          theme,
          css_width: vp.cssWidth,
          css_height: vp.cssHeight,
          dpr: vp.dpr,
          pixel_width: pngWidth,
          pixel_height: pngHeight,
          bytes: pngBuf.length,
          path: filePath,
        });

        const pairShiftEval = await cdp.send('Runtime.evaluate', {
          expression: shiftsSource,
          awaitPromise: true,
          returnByValue: true,
        });
        const pairShift = pairShiftEval?.result?.value || null;
        if (pairShift) {
          shiftsMatrix.push({
            viewport: vp.name,
            theme,
            dpr: vp.dpr,
            cls: Number(pairShift.cls || 0),
            clientWidth: Number(pairShift.clientWidth || vp.cssWidth),
            scrollWidth: Number(pairShift.scrollWidth || vp.cssWidth),
            overflowPx: Number(pairShift.overflowPx || 0),
            hasOverflow: Boolean(pairShift.hasOverflow),
            offenders: pairShift.offenders || [],
          });
          if (vp.name === '375x812') {
            if (!shifts375 || Number(pairShift.overflowPx || 0) > Number(shifts375.overflowPx || 0)) {
              shifts375 = pairShift;
            }
          }
        }
      }
    }

    try {
      await cdp.send('Browser.close');
    } catch {
      // Browser.close may terminate socket immediately
    }
    return {
      backend: 'native-cdp',
      screenshots,
      a11y,
      shiftsDesktop,
      shifts375,
      shiftsMatrix,
      consoleMessages,
      pageErrors,
      uidProjection,
    };
  } finally {
    if (cdp) cdp.close();
    if (child.pid && isPidAlive(child.pid)) {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      await sleep(200);
      if (isPidAlive(child.pid)) {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
    }
  }
}

export async function capturePage(options) {
  const {
    url,
    outDir,
    milestoneLighthouse = false,
    proxyServer = '',
    chromeBin: chromeOverride,
    agentBrowser: abOverride,
    cdmMcp: cdmOverride,
    timeoutMs = 30000,
  } = options;
  const normalizedProxy = String(proxyServer || '').replace(/^http:\/\//i, '').trim();
  if (normalizedProxy) {
    const pm = /^127\.0\.0\.1:(\d{1,5})$/.exec(normalizedProxy);
    const portNum = pm ? Number(pm[1]) : 0;
    if (!pm || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error(`Invalid --proxy-server (expected 127.0.0.1:<1..65535>): ${proxyServer}`);
    }
  }
  if (normalizedProxy && milestoneLighthouse) {
    throw new Error('milestoneLighthouse is disabled when --proxy-server SSRF isolation is active');
  }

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

  if (!bins.chromeBin) {
    throw new Error(
      'No Chrome/Chromium binary found (set ATHENA_CHROME_BIN or install Chrome/Chromium)',
    );
  }

  const shiftsSource = fs.readFileSync(new URL('./shifts.cjs', import.meta.url), 'utf8');
  const sessionId = `athena_qa_${process.pid}_${Date.now()}`;
  const abProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), `athena-qa-prof-${sessionId}-`));
  let cdmProfileDir = '';
  fs.chmodSync(abProfileDir, 0o700);

  const baselinePids = await listProcesses();
  const trackedChildPids = [];
  const startMs = Date.now();

  const useAgentBrowser = Boolean(bins.agentBrowser) && !normalizedProxy;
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

  let abClosed = !useAgentBrowser;
  let backend = useAgentBrowser ? 'agent-browser' : 'native-cdp';
  let screenshots = [];
  let a11y = null;
  let shiftsDesktop = null;
  let shifts375 = null;
  let shiftsMatrix = [];
  let consoleMessages = [];
  let pageErrors = [];
  let uidProjection = null;
  let lighthouse = null;
  let captureError = null;

  try {
    if (useAgentBrowser) {
      await runAb([
        '--executable-path',
        bins.chromeBin,
        '--profile',
        abProfileDir,
        'open',
        url,
      ]);
      await runAb(['wait', '150']);

      const rawFullSnapshot = (await runAb(['snapshot', '--json'])).trim();
      const rawInteractiveSnapshot = (await runAb(['snapshot', '-i', '--json'])).trim();
      uidProjection = projectCompactUid(rawInteractiveSnapshot, rawFullSnapshot);
      const interactiveProjection = projectCompactUid(
        rawInteractiveSnapshot,
        rawInteractiveSnapshot,
      );
      uidProjection.raw_interactive_json_chars = interactiveProjection.raw_chars;
      uidProjection.reduction_vs_interactive_pct = interactiveProjection.reduction_pct;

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

      const shiftsDesktopRaw = (await runAb(['eval', '--json', shiftsSource])).trim();
      shiftsDesktop = JSON.parse(shiftsDesktopRaw)?.data?.result || null;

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

          const pairShiftRaw = (await runAb(['eval', '--json', shiftsSource])).trim();
          const pairShift = JSON.parse(pairShiftRaw)?.data?.result || null;
          if (pairShift) {
            shiftsMatrix.push({
              viewport: vp.name,
              theme,
              dpr: vp.dpr,
              cls: Number(pairShift.cls || 0),
              clientWidth: Number(pairShift.clientWidth || vp.cssWidth),
              scrollWidth: Number(pairShift.scrollWidth || vp.cssWidth),
              overflowPx: Number(pairShift.overflowPx || 0),
              hasOverflow: Boolean(pairShift.hasOverflow),
              offenders: pairShift.offenders || [],
            });
            if (vp.name === '375x812') {
              if (!shifts375 || Number(pairShift.overflowPx || 0) > Number(shifts375.overflowPx || 0)) {
                shifts375 = pairShift;
              }
            }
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
    } else {
      const cdpOut = await captureViaNativeCdp({
        url,
        resolvedOutDir,
        chromeBin: bins.chromeBin,
        profileDir: abProfileDir,
        shiftsSource,
        timeoutMs,
        trackedChildPids,
        proxyServer: normalizedProxy,
      });
      backend = cdpOut.backend;
      screenshots = cdpOut.screenshots;
      a11y = cdpOut.a11y;
      shiftsDesktop = cdpOut.shiftsDesktop;
      shifts375 = cdpOut.shifts375;
      shiftsMatrix = cdpOut.shiftsMatrix || [];
      consoleMessages = cdpOut.consoleMessages;
      pageErrors = cdpOut.pageErrors;
      uidProjection = cdpOut.uidProjection;
    }

    if (milestoneLighthouse) {
      cdmProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), `athena-qa-cdm-prof-${sessionId}-`));
      fs.chmodSync(cdmProfileDir, 0o700);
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
    if (useAgentBrowser) {
      try {
        await runAb(['close']);
        abClosed = true;
      } catch {
        abClosed = false;
      }
    }
    await sleep(250);

    const markers = [sessionId, abProfileDir, ...(cdmProfileDir ? [cdmProfileDir] : [])];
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
    if (cdmProfileDir) fs.rmSync(cdmProfileDir, { recursive: true, force: true });

    const elapsedMs = Date.now() - startMs;

    if (!captureError) {
      const clsMax = Math.max(
        Number(shiftsDesktop?.cls || 0),
        Number(shifts375?.cls || 0),
        ...shiftsMatrix.map((m) => Number(m.cls || 0)),
      );
      const maxOverflowPx = Math.max(
        Number(shifts375?.overflowPx || 0),
        ...shiftsMatrix.map((m) => Number(m.overflowPx || 0)),
      );
      const report = {
        success: true,
        backend,
        chrome_bin: bins.chromeBin,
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
          max_overflow_px: maxOverflowPx,
          matrix: shiftsMatrix,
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
    proxyServer: '',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--url' && i + 1 < argv.length) {
      args.url = argv[++i];
    } else if ((arg === '--out' || arg === '--out-dir') && i + 1 < argv.length) {
      args.outDir = argv[++i];
    } else if (arg === '--proxy-server' && i + 1 < argv.length) {
      args.proxyServer = argv[++i];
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
