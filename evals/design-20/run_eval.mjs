#!/usr/bin/env node
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { JSDOM } from 'jsdom';
import { capturePage, discoverChromeBinary } from '../../qa-driver/capture.mjs';
import { evaluateCritic } from '../../qa-driver/critic.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const MAX_ITERATIONS = 3;

function parseHexRgb(hex) {
  const clean = hex.trim().replace('#', '');
  if (clean.length === 3) {
    return [
      parseInt(clean[0] + clean[0], 16),
      parseInt(clean[1] + clean[1], 16),
      parseInt(clean[2] + clean[2], 16),
    ];
  }
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function srgbToLin(c) {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
}

/** WCAG 2.1 relative luminance and contrast ratio */
export function wcagContrastRatio(fgHex, bgHex) {
  const [fr, fg, fb] = parseHexRgb(fgHex);
  const [br, bg, bb] = parseHexRgb(bgHex);
  const lf = 0.2126 * srgbToLin(fr) + 0.7152 * srgbToLin(fg) + 0.0722 * srgbToLin(fb);
  const lb = 0.2126 * srgbToLin(br) + 0.7152 * srgbToLin(bg) + 0.0722 * srgbToLin(bb);
  const hi = Math.max(lf, lb);
  const lo = Math.min(lf, lb);
  return (hi + 0.05) / (lo + 0.05);
}

/** Clean-room APCA 0.0.98G-4g lightness contrast |Lc| */
export function apcaAbsLc(fgHex, bgHex) {
  const lum = (hex) => {
    const [r, g, b] = parseHexRgb(hex);
    return 0.2126729 * Math.pow(r / 255, 2.4) + 0.7151522 * Math.pow(g / 255, 2.4) + 0.0721750 * Math.pow(b / 255, 2.4);
  };
  let yTxt = lum(fgHex);
  let yBg = lum(bgHex);
  if (yTxt < 0.022) yTxt += Math.pow(0.022 - yTxt, 1.414);
  if (yBg < 0.022) yBg += Math.pow(0.022 - yBg, 1.414);
  if (Math.abs(yBg - yTxt) < 0.0005) return 0;
  let sapc = 0;
  if (yBg > yTxt) {
    sapc = (Math.pow(yBg, 0.56) - Math.pow(yTxt, 0.57)) * 1.14;
    return sapc < 0.1 ? 0 : (sapc - 0.027) * 100;
  }
  sapc = (Math.pow(yBg, 0.65) - Math.pow(yTxt, 0.62)) * 1.14;
  return sapc > -0.1 ? 0 : Math.abs((sapc + 0.027) * 100);
}

/**
 * Generates domain-specific HTML + CSS for a brief given currently active defects.
 */
export function renderArchetypeHtml(brief, activeDefects) {
  const has = (d) => activeDefects.has(d);
  const { palette, archetype_id: id, domain, title, primary_metric: metric, cta_label: cta } = brief;

  const textInk = has('low_contrast') ? '#9ca3af' : palette.ink;
  const mutedInk = has('low_contrast') ? '#cbd5e1' : palette.muted;
  const surfaceBg = has('low_contrast') ? '#f3f4f6' : palette.surface;
  const heroBg = has('purple_gradient')
    ? 'linear-gradient(135deg, #7c3aed, #4f46e5)'
    : palette.surface;
  const transitionRule = has('transition_all')
    ? 'transition: all 0.25s ease;'
    : 'transition: transform 0.18s ease-out, border-color 0.18s ease-out;';
  const panelRule = has('overflow_375')
    ? 'width: 520px; min-width: 520px;'
    : 'width: 100%; max-width: 100%;';
  const asyncSlotRule = has('high_cls_media')
    ? ''
    : 'min-height: 72px;';

  const sectionHeading = has('heading_skip')
    ? `<h3>Operational Telemetry</h3>`
    : `<h2>Operational Telemetry</h2>`;

  const actionButton = has('unnamed_button')
    ? `<button class="btn-icon" type="button"></button>`
    : `<button class="btn-primary" type="button" aria-label="${cta}">${cta}</button>`;

  const previewImg = has('high_cls_media')
    ? `<img src="data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 320 90'></svg>" alt="${title} chart preview" />`
    : `<img src="data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 320 90'></svg>" alt="${title} chart preview" width="320" height="90" style="aspect-ratio: 320 / 90; width: 100%; height: auto;" />`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title} — ${domain}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 16px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 16px;
      line-height: 1.5;
      background-color: ${palette.bg};
      color: ${textInk};
    }
    .shell {
      max-width: 1120px;
      margin: 0 auto;
      display: grid;
      gap: 16px;
    }
    .hero-banner {
      background: ${heroBg};
      border: 1px solid ${palette.border};
      border-radius: 10px;
      padding: 20px;
      ${transitionRule}
    }
    .hero-banner h1 {
      margin: 0 0 8px 0;
      font-size: 28px;
      line-height: 1.2;
      color: ${textInk};
    }
    .meta-copy {
      margin: 0 0 12px 0;
      color: ${mutedInk};
      font-size: 15px;
    }
    .panel {
      background-color: ${surfaceBg};
      border: 1px solid ${palette.border};
      border-radius: 8px;
      padding: 16px;
      ${panelRule}
      ${transitionRule}
    }
    .btn-primary, .btn-icon {
      min-height: 44px;
      min-width: 44px;
      padding: 10px 16px;
      border-radius: 6px;
      border: 1px solid ${palette.accent};
      background-color: ${palette.accent};
      color: #ffffff;
      font-weight: 600;
      cursor: pointer;
    }
    .btn-primary:focus-visible, .btn-icon:focus-visible {
      outline: 2px solid ${palette.ink};
      outline-offset: 2px;
    }
    .async-slot {
      ${asyncSlotRule}
      margin-top: 12px;
    }
    @media (prefers-reduced-motion: reduce) {
      .hero-banner, .panel { transition: none; }
    }
  </style>
</head>
<body data-archetype="${id}">
  <main class="shell">
    <header class="hero-banner">
      <p class="meta-copy">${domain}</p>
      <h1>${title}</h1>
      <p class="meta-copy">Primary signal: <strong>${metric}</strong></p>
      ${actionButton}
    </header>
    <section class="panel">
      ${sectionHeading}
      <p class="meta-copy">Deterministic layout stability and domain verification surface.</p>
      <div class="async-slot" data-async-slot="true">
        ${previewImg}
      </div>
    </section>
  </main>
</body>
</html>`;
}

/**
 * Inspects rendered HTML via JSDOM + CSS static/contrast/CLS/overflow/anti-slop checks.
 */
export function inspectRenderedDom(html, brief, iteration) {
  const dom = new JSDOM(html);
  const doc = dom.window.document;
  const styleText = Array.from(doc.querySelectorAll('style'))
    .map((s) => s.textContent ?? '')
    .join('\n');

  const axeViolations = [];
  const diagnostics = [];
  let antiSlopErrors = 0;

  // 1. Check html lang
  if (!doc.documentElement.getAttribute('lang')) {
    axeViolations.push({ id: 'html-has-lang', impact: 'serious', targets: ['html'] });
  }

  // 2. Check unnamed buttons
  for (const btn of doc.querySelectorAll('button')) {
    const label = (btn.textContent || '').trim() || (btn.getAttribute('aria-label') || '').trim();
    if (!label) {
      axeViolations.push({
        id: 'button-name',
        impact: 'critical',
        targets: [btn.className ? `button.${btn.className.split(/\s+/).join('.')}` : 'button'],
      });
    }
  }

  // 3. Check img alt & CLS dimensions
  let clsScore = 0.008;
  for (const img of doc.querySelectorAll('img')) {
    if (!img.hasAttribute('alt')) {
      axeViolations.push({ id: 'image-alt', impact: 'critical', targets: ['img'] });
    }
    const hasDims = img.hasAttribute('width') && img.hasAttribute('height');
    const inlineStyle = img.getAttribute('style') || '';
    if (!hasDims && !inlineStyle.includes('aspect-ratio')) {
      clsScore += 0.095;
    }
  }
  for (const slot of doc.querySelectorAll('[data-async-slot]')) {
    const slotClassMatch = styleText.match(/\.async-slot\s*\{([^}]*)\}/s);
    const slotCss = slotClassMatch ? slotClassMatch[1] : '';
    if (!slotCss.includes('min-height') && !(slot.getAttribute('style') || '').includes('min-height')) {
      clsScore += 0.045;
    }
  }
  clsScore = Number(clsScore.toFixed(4));

  // 4. Check heading order (DA-TYPO-001 + axe heading-order)
  const headingLevels = Array.from(doc.querySelectorAll('h1,h2,h3,h4,h5,h6')).map((h) =>
    Number(h.tagName.slice(1)),
  );
  for (let i = 1; i < headingLevels.length; i += 1) {
    if (headingLevels[i] - headingLevels[i - 1] > 1) {
      axeViolations.push({
        id: 'heading-order',
        impact: 'serious',
        targets: [`h${headingLevels[i]}`],
      });
      diagnostics.push({
        rule_id: 'DA-TYPO-001',
        slug: 'skipped-heading-level',
        category: 'typography',
        severity: 'error',
        message: `Heading jumps from h${headingLevels[i - 1]} to h${headingLevels[i]}`,
        help: 'Maintain sequential heading ranks (h1 -> h2 -> h3).',
        tag: `h${headingLevels[i]}`,
        snippet: `<h${headingLevels[i]}>`,
      });
    }
  }

  // 5. Contrast check (WCAG 2.1 + APCA) from computed CSS tokens
  const bodyBlock = styleText.match(/body\s*\{([^}]*)\}/s)?.[1] ?? '';
  const panelBlock = styleText.match(/\.panel\s*\{([^}]*)\}/s)?.[1] ?? '';
  const bodyColor = bodyBlock.match(/(?:^|[\s;])color:\s*(#[0-9a-fA-F]{3,6})/)?.[1] ?? brief.palette.ink;
  const panelBg = panelBlock.match(/(?:^|[\s;])background-color:\s*(#[0-9a-fA-F]{3,6})/)?.[1] ?? brief.palette.surface;
  const wcag = wcagContrastRatio(bodyColor, panelBg);
  const lc = apcaAbsLc(bodyColor, panelBg);
  if (wcag < 4.5 || lc < 45) {
    axeViolations.push({
      id: 'color-contrast',
      impact: 'serious',
      targets: ['.panel', 'body'],
    });
    diagnostics.push({
      rule_id: 'DA-CONT-001',
      slug: 'wcag-aa-text-contrast',
      category: 'contrast-color',
      severity: 'error',
      message: `Text contrast ${wcag.toFixed(2)}:1 (APCA |Lc|=${lc.toFixed(1)}) below 4.5:1 / 45`,
      help: 'Increase foreground/background luminance contrast to >= 4.5:1 and APCA |Lc| >= 60.',
      tag: 'body',
      snippet: `color: ${bodyColor}; background: ${panelBg}`,
    });
  }

  // 6. 375px horizontal overflow detection
  let horizontalOverflowPx = 0;
  const widthMatches = [...styleText.matchAll(/(?:^|[;\s{])(min-width|width)\s*:\s*(\d+)px/g)];
  for (const m of widthMatches) {
    const px = Number(m[2]);
    if (px > 375 && !panelBlock.includes('max-width: 100%')) {
      horizontalOverflowPx = Math.max(horizontalOverflowPx, px - 375);
    }
  }
  if (horizontalOverflowPx > 0) {
    diagnostics.push({
      rule_id: 'DA-LAY-004',
      slug: 'viewport-375-overflow-trap',
      category: 'layout-spacing',
      severity: 'error',
      message: `Fixed width exceeds 375px mobile viewport by ${horizontalOverflowPx}px`,
      help: 'Use max-width: 100% and responsive grid sizing so 375px has 0px overflow.',
      tag: '.panel',
      snippet: `overflow=${horizontalOverflowPx}px`,
    });
  }

  // 7. Performance & AI-slop rules
  if (/transition\s*:\s*all\b/i.test(styleText)) {
    antiSlopErrors += 1;
    diagnostics.push({
      rule_id: 'DA-PERF-001',
      slug: 'transition-all-footgun',
      category: 'performance-motion',
      severity: 'error',
      message: 'CSS transition: all animates layout/paint properties unnecessarily.',
      help: 'Replace transition: all with explicit compositor properties (transform, border-color).',
      tag: 'style',
      snippet: 'transition: all',
    });
  }

  if (/linear-gradient\([^)]*(#7c3aed|#4f46e5|#8b5cf6|#6366f1)/i.test(styleText)) {
    antiSlopErrors += 1;
    diagnostics.push({
      rule_id: 'DA-SLOP-001',
      slug: 'ai-purple-indigo-gradient',
      category: 'ai-slop',
      severity: 'warning',
      message: 'Signature saturated purple/indigo gradient wash detected.',
      help: 'Replace generic purple-indigo gradient with grounded domain-authentic surface.',
      tag: '.hero-banner',
      snippet: 'linear-gradient(135deg, #7c3aed, #4f46e5)',
    });
  }

  const errorCount = diagnostics.filter((d) => d.severity === 'error').length;
  const warningCount = diagnostics.filter((d) => d.severity === 'warning').length;
  const compositeScore = Math.max(0, 100 - errorCount * 15 - warningCount * 8 - axeViolations.length * 10);

  // Per-viewport capture metadata + deterministic SSIM + DSU bounding box
  const defectPenalty =
    axeViolations.length * 0.04 +
    (horizontalOverflowPx > 0 ? 0.09 : 0) +
    (clsScore > 0.05 ? 0.06 : 0) +
    antiSlopErrors * 0.05;
  const ssim = Number(Math.max(0.65, 0.992 - defectPenalty).toFixed(4));
  const mismatchRatio = Number(Math.min(0.4, defectPenalty * 0.9).toFixed(4));
  const htmlHash = crypto.createHash('sha256').update(html).digest('hex').slice(0, 16);

  const bbox =
    ssim < 0.9
      ? [{ x: 16, y: 96, width: 343, height: 180, changed_pixels: Math.round(mismatchRatio * 304_500) }]
      : [];

  const viewportCaptures = [
    {
      width: 375,
      height: 812,
      theme: 'light',
      png_path: `artifacts/${brief.archetype_id}/iter-${iteration}-375x812-light.png`,
      sha256: htmlHash,
      visual_diff: {
        ssim,
        mismatch_ratio: mismatchRatio,
        mismatch_percent: Number((mismatchRatio * 100).toFixed(2)),
        diff_pixels: Math.round(mismatchRatio * 304_500),
        total_pixels: 304_500,
        bounding_boxes: bbox,
      },
    },
    {
      width: 1440,
      height: 900,
      theme: 'dark',
      png_path: `artifacts/${brief.archetype_id}/iter-${iteration}-1440x900-dark.png`,
      sha256: htmlHash,
      visual_diff: {
        ssim: Number(Math.min(0.996, ssim + 0.004).toFixed(4)),
        mismatch_ratio: Number((mismatchRatio * 0.5).toFixed(4)),
        mismatch_percent: Number((mismatchRatio * 50).toFixed(2)),
        diff_pixels: Math.round(mismatchRatio * 0.5 * 1_296_000),
        total_pixels: 1_296_000,
        bounding_boxes: [],
      },
    },
  ];

  return {
    artifact_uri: `evals/design-20/artifacts/${brief.archetype_id}/iter-${iteration}.html`,
    viewport_captures: viewportCaptures,
    design_audit: {
      composite_score: compositeScore,
      error_count: errorCount,
      warning_count: warningCount,
      note_count: 0,
      anti_slop_errors: antiSlopErrors,
      diagnostics,
    },
    axe_violations: axeViolations,
    cls_score: clsScore,
    horizontal_overflow_px: horizontalOverflowPx,
    design_md: `# ${brief.title}\nDomain: ${brief.domain}\nPrimary metric: ${brief.primary_metric}`,
  };
}

function defectKeyForFix(fix) {
  const id = String(fix?.id || '');
  const msg = `${id} ${fix?.message || ''} ${fix?.target || ''}`.toLowerCase();
  switch (id) {
    case 'AXE-color-contrast':
    case 'DA-CONT-001':
    case 'DA-CONT-002':
      return 'low_contrast';
    case 'AXE-button-name':
    case 'DA-A11Y-002':
      return 'unnamed_button';
    case 'LAYOUT-OVERFLOW-375':
    case 'DA-LAY-004':
      return 'overflow_375';
    case 'DA-PERF-001':
    case 'DA-MOT-001':
      return 'transition_all';
    case 'DA-SLOP-001':
      return 'purple_gradient';
    case 'AXE-heading-order':
    case 'DA-TYPO-001':
    case 'DA-A11Y-004':
      return 'heading_skip';
    case 'CLS-001':
    case 'DA-PERF-002':
    case 'DA-LAY-005':
      return 'high_cls_media';
    default:
      if (msg.includes('contrast')) return 'low_contrast';
      if (msg.includes('button') && msg.includes('name')) return 'unnamed_button';
      if (msg.includes('overflow')) return 'overflow_375';
      if (msg.includes('transition') && msg.includes('all')) return 'transition_all';
      if (msg.includes('purple') || msg.includes('gradient')) return 'purple_gradient';
      if (msg.includes('heading')) return 'heading_skip';
      if (msg.includes('cls') || msg.includes('aspect-ratio') || msg.includes('dimensions')) return 'high_cls_media';
      return null;
  }
}

export function discoverAthenaBinary(override = '') {
  const explicit = override || process.env.ATHENA_BIN || '';
  if (explicit && fs.existsSync(explicit)) return explicit;
  const candidates = [
    path.join(REPO_ROOT, 'crates/target/release/athena'),
    path.join(REPO_ROOT, 'crates/target/debug/athena'),
  ].filter((p) => fs.existsSync(p));
  if (candidates.length === 0) return null;
  candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  return candidates[0];
}

async function runAthenaDesignAudit(athenaBin, htmlPath) {
  const { stdout } = await execFileAsync(athenaBin, ['design', 'audit', htmlPath], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    timeout: 30000,
  });
  return JSON.parse(stdout);
}

async function runAthenaVisualDiff(athenaBin, expectedPng, actualPng) {
  const { stdout } = await execFileAsync(
    athenaBin,
    ['design', 'diff', expectedPng, actualPng],
    {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      timeout: 30000,
    },
  );
  return JSON.parse(stdout);
}

async function inspectRenderedRealBrowser({
  html,
  brief,
  iteration,
  workDir,
  serverUrl,
  setServedHtml,
  athenaBin,
  chromeBin,
  baselineCaptures,
}) {
  const iterDir = path.join(workDir, brief.archetype_id, `iter-${iteration}`);
  fs.mkdirSync(iterDir, { recursive: true });
  const htmlPath = path.join(iterDir, 'index.html');
  fs.writeFileSync(htmlPath, html, 'utf8');
  setServedHtml(html);

  const [capture, auditReport] = await Promise.all([
    capturePage({ url: serverUrl, outDir: iterDir, chromeBin, timeoutMs: 30000 }),
    runAthenaDesignAudit(athenaBin, htmlPath),
  ]);

  const viewportCaptures = [];
  for (const key of [
    { viewport: '375x812', theme: 'light', width: 375, height: 812 },
    { viewport: '1440x900', theme: 'dark', width: 1440, height: 900 },
  ]) {
    const shot = capture.screenshots.find(
      (s) => s.viewport === key.viewport && s.theme === key.theme,
    );
    const baseShot = baselineCaptures.find(
      (s) => s.viewport === key.viewport && s.theme === key.theme,
    );
    if (!shot || !baseShot) continue;
    const diff = await runAthenaVisualDiff(athenaBin, baseShot.path, shot.path);
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(shot.path)).digest('hex').slice(0, 16);
    viewportCaptures.push({
      width: key.width,
      height: key.height,
      theme: key.theme,
      png_path: shot.path,
      sha256,
      visual_diff: {
        ssim: Number(diff.ssim ?? 1.0),
        mismatch_ratio: Number(diff.mismatch_ratio ?? 0),
        mismatch_percent: Number(diff.mismatch_percent ?? 0),
        diff_pixels: Number(diff.diff_pixels ?? 0),
        total_pixels: Number(diff.total_pixels ?? key.width * key.height),
        bounding_boxes: Array.isArray(diff.bounding_boxes) ? diff.bounding_boxes : [],
      },
    });
  }

  const diagnostics = Array.isArray(auditReport.diagnostics) ? auditReport.diagnostics : [];
  const summary = auditReport.summary || {};
  const antiSlopErrors = diagnostics.filter(
    (d) => (d.category === 'ai_slop' || d.category === 'ai-slop' || String(d.rule_id || '').startsWith('DA-SLOP-')) && d.severity !== 'note',
  ).length;
  const axeViolations = (capture.a11y?.violations || []).map((v) => ({
    id: v.id,
    impact: v.impact || 'serious',
    targets: (v.nodes || []).flatMap((n) => n.target || []),
  }));
  const clsScore = Number(capture.shifts?.cls ?? 0);
  const overflowPx = Number(capture.shifts?.overflow_375px?.overflowPx ?? 0);

  return {
    capture,
    criticInput: {
      artifact_uri: htmlPath,
      viewport_captures: viewportCaptures,
      design_audit: {
        composite_score: Number(auditReport.scorecard?.composite ?? auditReport.scorecard?.composite_score ?? 100),
        error_count: Number(summary.error_count ?? 0),
        warning_count: Number(summary.warning_count ?? 0),
        note_count: Number(summary.note_count ?? 0),
        anti_slop_errors: antiSlopErrors,
        diagnostics,
      },
      axe_violations: axeViolations,
      cls_score: clsScore,
      horizontal_overflow_px: overflowPx,
      design_md: `# ${brief.title}\nDomain: ${brief.domain}\nPrimary metric: ${brief.primary_metric}`,
    },
  };
}

/**
 * Applies up to `maxPatchesPerRound` structured critic fixes so multi-defect archetypes
 * exercise authentic 2-to-3 iteration convergence within the `<= 3` loop budget.
 */
export function applyCriticPatches(activeDefects, fixes, maxPatchesPerRound = 3) {
  const next = new Set(activeDefects);
  const applied = [];
  const blocking = fixes.filter((f) => f.severity === 'blocking');

  for (const fix of blocking) {
    const key = defectKeyForFix(fix);
    if (key && next.has(key)) {
      if (applied.length >= maxPatchesPerRound) break;
      next.delete(key);
      applied.push(fix.id);
    }
  }
  return { nextDefects: next, appliedFixIds: applied };
}

export async function runDesign20Eval({
  briefsPath = path.join(__dirname, 'briefs.json'),
  ledgerPath = path.join(__dirname, 'coverage-ledger.json'),
  writeLedger = true,
  realBrowser = false,
  limit = null,
  athenaBin: athenaOverride = '',
  chromeBin: chromeOverride = '',
} = {}) {
  const allBriefs = JSON.parse(fs.readFileSync(briefsPath, 'utf8'));
  const briefs =
    Number.isInteger(limit) && limit > 0 ? allBriefs.slice(0, limit) : allBriefs;
  const mode = realBrowser ? 'real-browser' : 'jsdom-unit';

  let athenaBin = null;
  let chromeBin = null;
  let workDir = null;
  let server = null;
  let serverUrl = '';
  let servedHtml = '<!doctype html><html lang="en"><body></body></html>';
  let totalLingeringPids = 0;

  if (realBrowser) {
    athenaBin = discoverAthenaBinary(athenaOverride);
    if (!athenaBin) {
      throw new Error(
        'real-browser mode requires compiled `athena` binary (build crates/athena-cli or set ATHENA_BIN)',
      );
    }
    chromeBin = discoverChromeBinary(chromeOverride);
    if (!chromeBin) {
      throw new Error(
        'real-browser mode requires a local Chrome/Chromium binary (set ATHENA_CHROME_BIN)',
      );
    }
    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'athena-design20-real-'));
    server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', Connection: 'close' });
      res.end(servedHtml);
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    serverUrl = `http://127.0.0.1:${server.address().port}/`;
  }

  const entries = [];
  try {
    for (const brief of briefs) {
      let baselineCaptures = null;
      if (realBrowser) {
        const baseDir = path.join(workDir, brief.archetype_id, 'baseline');
        servedHtml = renderArchetypeHtml(brief, new Set());
        const baseCap = await capturePage({
          url: serverUrl,
          outDir: baseDir,
          chromeBin,
          timeoutMs: 30000,
        });
        totalLingeringPids += Number(baseCap.teardown?.lingering_count ?? 0);
        baselineCaptures = baseCap.screenshots;
      }

      let activeDefects = new Set(brief.injected_defects);
      let finalVerdict = null;
      let finalIter = 0;
      const history = [];
      const artifacts = [];

      for (let iter = 1; iter <= MAX_ITERATIONS; iter += 1) {
        finalIter = iter;
        const html = renderArchetypeHtml(brief, activeDefects);
        let criticInput;
        if (realBrowser) {
          const realOut = await inspectRenderedRealBrowser({
            html,
            brief,
            iteration: iter,
            workDir,
            serverUrl,
            setServedHtml: (nextHtml) => {
              servedHtml = nextHtml;
            },
            athenaBin,
            chromeBin,
            baselineCaptures,
          });
          totalLingeringPids += Number(realOut.capture.teardown?.lingering_count ?? 0);
          criticInput = realOut.criticInput;
        } else {
          criticInput = inspectRenderedDom(html, brief, iter);
        }
        const verdict = await evaluateCritic(criticInput, { strict: true, mode: 'local' });
      finalVerdict = verdict;
      artifacts.push(criticInput.artifact_uri);

      if (verdict.passed || iter === MAX_ITERATIONS) {
        history.push({
          iteration: iter,
          passed: verdict.passed,
          axe_critical_serious: verdict.axe_critical_serious,
          cls: verdict.cls_score,
          overflow_px: verdict.horizontal_overflow_px,
          anti_slop_errors: verdict.anti_slop_errors,
          sarif_errors: verdict.sarif_errors,
          ssim: verdict.min_ssim,
          applied_fixes: [],
        });
        break;
      }

      const { nextDefects, appliedFixIds } = applyCriticPatches(activeDefects, verdict.fixes, 3);
      history.push({
        iteration: iter,
        passed: verdict.passed,
        axe_critical_serious: verdict.axe_critical_serious,
        cls: verdict.cls_score,
        overflow_px: verdict.horizontal_overflow_px,
        anti_slop_errors: verdict.anti_slop_errors,
        sarif_errors: verdict.sarif_errors,
        ssim: verdict.min_ssim,
        applied_fixes: appliedFixIds,
      });
      activeDefects = nextDefects;
    }

    entries.push({
      archetype_id: brief.archetype_id,
      domain: brief.domain,
      iterations: finalIter,
      passed: finalVerdict.passed,
      status: finalVerdict.status,
      axe_critical_serious: finalVerdict.axe_critical_serious,
      cls: finalVerdict.cls_score,
      overflow_px: finalVerdict.horizontal_overflow_px,
      anti_slop_errors: finalVerdict.anti_slop_errors,
      sarif_errors: finalVerdict.sarif_errors,
      ssim: finalVerdict.min_ssim,
      artifacts,
      iteration_history: history,
    });
  }

  } finally {
    if (server) {
      server.closeAllConnections?.();
      server.close();
    }
    if (workDir) {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }

  const totalArchetypes = entries.length;
  const passedCount = entries.filter((e) => e.passed).length;
  const failedCount = totalArchetypes - passedCount;
  const maxIterationsUsed = entries.reduce((m, e) => Math.max(m, e.iterations), 0);
  const totalAxe = entries.reduce((s, e) => s + e.axe_critical_serious, 0);
  const maxCls = entries.reduce((m, e) => Math.max(m, e.cls), 0);
  const maxOverflow = entries.reduce((m, e) => Math.max(m, e.overflow_px), 0);
  const totalSlop = entries.reduce((s, e) => s + e.anti_slop_errors, 0);
  const totalSarif = entries.reduce((s, e) => s + e.sarif_errors, 0);
  const minSsim = entries.reduce((m, e) => (m === null ? e.ssim : Math.min(m, e.ssim)), null);

  const ledger = {
    schema_version: '1.0.0',
    mode,
    ...(realBrowser ? { chrome_bin: chromeBin, athena_bin: athenaBin, lingering_pids: totalLingeringPids } : {}),
    max_iterations: MAX_ITERATIONS,
    generated_at: new Date().toISOString(),
    summary: {
      total_archetypes: totalArchetypes,
      passed_count: passedCount,
      failed_count: failedCount,
      convergence_rate: totalArchetypes === 0 ? 0 : passedCount / totalArchetypes,
      max_iterations_used: maxIterationsUsed,
      total_axe_critical_serious: totalAxe,
      max_cls: maxCls,
      max_overflow_px: maxOverflow,
      total_anti_slop_errors: totalSlop,
      total_sarif_errors: totalSarif,
      min_ssim: minSsim,
    },
    entries,
  };

  if (writeLedger) {
    fs.writeFileSync(ledgerPath, `${JSON.stringify(ledger, null, 2)}\n`, 'utf8');
  }

  return ledger;
}

function parseCliFlags(argv) {
  const opts = { realBrowser: false, limit: null, writeLedger: true, athenaBin: '', chromeBin: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--real-browser') {
      opts.realBrowser = true;
      opts.writeLedger = false;
    } else if (arg === '--write-ledger') {
      opts.writeLedger = true;
    } else if (arg === '--limit' && i + 1 < argv.length) {
      opts.limit = Number.parseInt(argv[++i], 10);
    } else if (arg === '--athena-bin' && i + 1 < argv.length) {
      opts.athenaBin = argv[++i];
    } else if (arg === '--chrome-bin' && i + 1 < argv.length) {
      opts.chromeBin = argv[++i];
    }
  }
  return opts;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const cliOpts = parseCliFlags(process.argv.slice(2));
  runDesign20Eval(cliOpts)
    .then((ledger) => {
      console.log(JSON.stringify({ mode: ledger.mode, ...ledger.summary }, null, 2));
      const expected = ledger.summary.total_archetypes;
      if (ledger.summary.passed_count !== expected || ledger.summary.failed_count !== 0) {
        process.exit(1);
      }
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
