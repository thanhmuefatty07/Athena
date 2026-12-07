#!/usr/bin/env node
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const MAX_CRITIC_ITERATIONS = 3;
export const DEFAULT_THRESHOLDS = Object.freeze({
  max_cls: 0.05,
  max_overflow_px: 0,
  min_ssim: 0.9,
  max_mismatch_ratio: 0.05,
  max_iterations: MAX_CRITIC_ITERATIONS,
});

export const FORBIDDEN_ISOLATION_KEYS = Object.freeze([
  'prompt',
  'generator_prompt',
  'generatorprompt',
  'system_prompt',
  'systemprompt',
  'cot',
  'chain_of_thought',
  'chainofthought',
  'generator_cot',
  'generatorcot',
  'reasoning',
  'messages',
]);

export const ALLOWED_CRITIC_INPUT_KEYS = Object.freeze([
  'artifact_uri',
  'viewport_captures',
  'design_audit',
  'axe_violations',
  'cls_score',
  'horizontal_overflow_px',
  'design_md',
]);

export class CriticIsolationError extends Error {
  constructor(message, forbiddenKeys = []) {
    super(message);
    this.name = 'CriticIsolationError';
    this.forbiddenKeys = forbiddenKeys;
  }
}

function normalizeKey(key) {
  return String(key).trim().toLowerCase().replace(/-/g, '_');
}

/**
 * Iteratively scans any JS/JSON object graph for forbidden prompt or CoT keys.
 */
export function findForbiddenIsolationKeys(value) {
  const found = [];
  const stack = [value];
  const seen = new Set();

  while (stack.length > 0) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (seen.has(node)) continue;
    seen.add(node);

    if (Array.isArray(node)) {
      for (const item of node) stack.push(item);
      continue;
    }

    for (const [k, v] of Object.entries(node)) {
      if (FORBIDDEN_ISOLATION_KEYS.includes(normalizeKey(k))) {
        found.push(k);
      }
      if (v && typeof v === 'object') {
        stack.push(v);
      }
    }
  }
  return found;
}

function sanitizeBoundingBox(box) {
  return {
    x: Number(box?.x ?? 0),
    y: Number(box?.y ?? 0),
    width: Number(box?.width ?? 0),
    height: Number(box?.height ?? 0),
    changed_pixels: Number(box?.changed_pixels ?? 0),
  };
}

function sanitizeVisualDiff(diff) {
  if (!diff || typeof diff !== 'object') return null;
  return {
    ssim: Number(diff.ssim),
    mismatch_ratio: Number(diff.mismatch_ratio ?? 0),
    mismatch_percent: Number(diff.mismatch_percent ?? Number(diff.mismatch_ratio ?? 0) * 100),
    diff_pixels: Number(diff.diff_pixels ?? 0),
    total_pixels: Number(diff.total_pixels ?? 0),
    bounding_boxes: Array.isArray(diff.bounding_boxes)
      ? diff.bounding_boxes.map(sanitizeBoundingBox)
      : [],
  };
}

function sanitizeViewportCapture(cap) {
  const theme = String(cap?.theme ?? 'light').toLowerCase() === 'dark' ? 'dark' : 'light';
  return {
    width: Number(cap?.width ?? 0),
    height: Number(cap?.height ?? 0),
    theme,
    png_path: String(cap?.png_path ?? ''),
    sha256: String(cap?.sha256 ?? ''),
    visual_diff: cap?.visual_diff ? sanitizeVisualDiff(cap.visual_diff) : null,
  };
}

function sanitizeDiagnostic(diag) {
  return {
    rule_id: String(diag?.rule_id ?? 'DA-UNKNOWN'),
    slug: String(diag?.slug ?? ''),
    category: String(diag?.category ?? 'ai-slop'),
    severity: String(diag?.severity ?? 'warning').toLowerCase(),
    message: String(diag?.message ?? ''),
    help: String(diag?.help ?? ''),
    tag: String(diag?.tag ?? 'document'),
    snippet: String(diag?.snippet ?? ''),
  };
}

function sanitizeDesignAudit(audit) {
  const raw = audit && typeof audit === 'object' ? audit : {};
  return {
    composite_score: Number(raw.composite_score ?? 100),
    error_count: Number(raw.error_count ?? 0),
    warning_count: Number(raw.warning_count ?? 0),
    note_count: Number(raw.note_count ?? 0),
    anti_slop_errors: Number(raw.anti_slop_errors ?? 0),
    diagnostics: Array.isArray(raw.diagnostics) ? raw.diagnostics.map(sanitizeDiagnostic) : [],
  };
}

function sanitizeAxeViolation(v) {
  const impact = String(v?.impact ?? 'moderate').toLowerCase();
  return {
    id: String(v?.id ?? 'unknown-axe-rule'),
    impact: ['critical', 'serious', 'moderate', 'minor'].includes(impact) ? impact : 'serious',
    targets: Array.isArray(v?.targets) ? v.targets.map((t) => String(t)) : [],
  };
}

/**
 * Strict prompt-stripping firewall.
 * - By default (`strict: false`), strips all prompt/system_prompt/cot/unknown fields
 *   and returns `{ sanitized, strippedKeys }`.
 * - With `strict: true`, throws `CriticIsolationError` if any forbidden key or unknown
 *   top-level key is present.
 */
export function inspectAndSanitizeCriticInput(rawInput, { strict = false } = {}) {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new CriticIsolationError('CriticInput must be a plain JSON object');
  }

  const forbidden = findForbiddenIsolationKeys(rawInput);
  const unknownTopLevel = Object.keys(rawInput).filter(
    (k) => !ALLOWED_CRITIC_INPUT_KEYS.includes(k),
  );

  if (strict && (forbidden.length > 0 || unknownTopLevel.length > 0)) {
    throw new CriticIsolationError(
      `Rejected non-isolated fields: ${[...forbidden, ...unknownTopLevel].join(', ')}`,
      forbidden,
    );
  }

  const sanitized = {
    artifact_uri: String(rawInput.artifact_uri ?? 'index.html'),
    viewport_captures: Array.isArray(rawInput.viewport_captures)
      ? rawInput.viewport_captures.map(sanitizeViewportCapture)
      : [],
    design_audit: sanitizeDesignAudit(rawInput.design_audit),
    axe_violations: Array.isArray(rawInput.axe_violations)
      ? rawInput.axe_violations.map(sanitizeAxeViolation)
      : [],
    cls_score: Number(rawInput.cls_score ?? 0),
    horizontal_overflow_px: Number(rawInput.horizontal_overflow_px ?? 0),
    design_md:
      rawInput.design_md === undefined || rawInput.design_md === null
        ? null
        : String(rawInput.design_md),
  };

  return {
    sanitized,
    strippedKeys: Array.from(new Set([...forbidden, ...unknownTopLevel])),
  };
}

export function sanitizeCriticInput(rawInput, options = {}) {
  return inspectAndSanitizeCriticInput(rawInput, options).sanitized;
}

function remediationForAxeRule(ruleId) {
  switch (ruleId) {
    case 'color-contrast':
      return 'Increase foreground/background contrast to >= 4.5:1 for normal text and >= 3.0:1 for large text/UI controls.';
    case 'button-name':
      return 'Add visible text or a descriptive aria-label to every <button> element.';
    case 'image-alt':
      return 'Provide meaningful alt text (or alt="") on all <img> tags.';
    case 'label':
      return 'Associate a <label for="..."> or aria-label with every form control.';
    case 'heading-order':
      return 'Ensure heading levels increment sequentially without skipping ranks (h1 -> h2 -> h3).';
    case 'html-has-lang':
      return 'Add a valid lang attribute to the root <html> element.';
    default:
      return `Remediate accessibility violation "${ruleId}" according to WCAG 2.1 AA.`;
  }
}

function isAiSlopCategory(category) {
  const norm = String(category ?? '').toLowerCase();
  return norm === 'ai-slop' || norm === 'aislop' || norm === 'ai_slop';
}

/**
 * Deterministic local rule + metric critic matching Rust `athena_design_audit::evaluate_critic`.
 */
export function evaluateCriticLocal(rawInput, customThresholds = {}, options = {}) {
  const thresholds = { ...DEFAULT_THRESHOLDS, ...customThresholds };
  const { sanitized: input, strippedKeys } = inspectAndSanitizeCriticInput(rawInput, options);
  const fixes = [];

  // 1. Accessibility violations (`critical` and `serious` block).
  let axeCriticalSerious = 0;
  for (const v of input.axe_violations) {
    const isBlocking = v.impact === 'critical' || v.impact === 'serious';
    if (isBlocking) axeCriticalSerious += 1;
    fixes.push({
      id: `AXE-${v.id}`,
      category: 'accessibility',
      severity: isBlocking ? 'blocking' : 'advisory',
      target: v.targets.length > 0 ? v.targets.join(', ') : 'document',
      message: `axe rule "${v.id}" failed with "${v.impact}" impact`,
      action: remediationForAxeRule(v.id),
    });
  }

  // 2. CLS gate (<= 0.05).
  if (!Number.isFinite(input.cls_score) || input.cls_score < 0 || input.cls_score > thresholds.max_cls) {
    fixes.push({
      id: 'CLS-001',
      category: 'cls',
      severity: 'blocking',
      target: 'img, video, [data-async-slot]',
      message: `CLS score ${Number(input.cls_score).toFixed(4)} violates threshold <= ${thresholds.max_cls.toFixed(2)}`,
      action: 'Add explicit width/height attributes or CSS aspect-ratio and reserve min-height on dynamic slots.',
    });
  }

  // 3. Horizontal overflow gate (== 0).
  if (
    !Number.isFinite(input.horizontal_overflow_px) ||
    input.horizontal_overflow_px < 0 ||
    input.horizontal_overflow_px > thresholds.max_overflow_px
  ) {
    fixes.push({
      id: 'LAYOUT-OVERFLOW-375',
      category: 'overflow',
      severity: 'blocking',
      target: 'body, main, .grid, .table-wrap',
      message: `Horizontal overflow of ${input.horizontal_overflow_px}px exceeds ${thresholds.max_overflow_px}px limit`,
      action: 'Set box-sizing: border-box, max-width: 100%, overflow-wrap: anywhere, and responsive auto-fit/minmax grids.',
    });
  }

  // 4. Design audit / SARIF / Anti-slop gate.
  let diagErrorCount = 0;
  let diagAntiSlopErrors = 0;
  let blockingSlopFixes = 0;
  let blockingAuditFixes = 0;

  for (const d of input.design_audit.diagnostics) {
    const isSlop = isAiSlopCategory(d.category) || d.rule_id.startsWith('DA-SLOP-');
    const isSlopBlocking = isSlop && d.severity !== 'note';
    const isError = d.severity === 'error';
    if (isError) diagErrorCount += 1;
    if (isSlopBlocking) diagAntiSlopErrors += 1;

    let severity = 'advisory';
    if (isError || isSlopBlocking) {
      severity = 'blocking';
      if (isSlopBlocking) blockingSlopFixes += 1;
      else blockingAuditFixes += 1;
    }

    fixes.push({
      id: d.rule_id,
      category: isSlop ? 'anti_slop' : 'design_audit',
      severity,
      target: d.tag || 'document',
      message: d.message,
      action: d.help || `Resolve design audit rule ${d.rule_id}.`,
    });
  }

  const sarifErrors = Math.max(input.design_audit.error_count, diagErrorCount);
  const antiSlopErrors = Math.max(input.design_audit.anti_slop_errors, diagAntiSlopErrors);

  if (antiSlopErrors > blockingSlopFixes) {
    fixes.push({
      id: 'ANTI-SLOP-SUMMARY',
      category: 'anti_slop',
      severity: 'blocking',
      target: 'document',
      message: `${antiSlopErrors} anti-slop error(s) reported in design_audit`,
      action: 'Eliminate banned purple/indigo gradients, neon glows, gradient text clips, raw emojis in chrome, and generic AI copy.',
    });
  }

  if (sarifErrors > blockingAuditFixes + blockingSlopFixes) {
    fixes.push({
      id: 'SARIF-ERROR-SUMMARY',
      category: 'design_audit',
      severity: 'blocking',
      target: 'document',
      message: `${sarifErrors} SARIF error(s) reported in design_audit`,
      action: 'Resolve all error-level accessibility and structural HTML diagnostics.',
    });
  }

  // 5. Visual regression gate across viewport captures.
  let minSsim = null;
  for (const cap of input.viewport_captures) {
    if (!cap.visual_diff) continue;
    const diff = cap.visual_diff;
    if (Number.isFinite(diff.ssim)) {
      minSsim = minSsim === null ? diff.ssim : Math.min(minSsim, diff.ssim);
    }
    const ssimFailed = !Number.isFinite(diff.ssim) || diff.ssim < thresholds.min_ssim;
    const mismatchFailed =
      !Number.isFinite(diff.mismatch_ratio) || diff.mismatch_ratio > thresholds.max_mismatch_ratio;
    if (ssimFailed || mismatchFailed) {
      const topBox = diff.bounding_boxes[0];
      const bboxHint = topBox
        ? `region (${topBox.x}, ${topBox.y}, ${topBox.width}x${topBox.height}, ${topBox.changed_pixels} px)`
        : 'full viewport';
      fixes.push({
        id: `VISUAL-DIFF-${cap.width}x${cap.height}-${cap.theme}`,
        category: 'visual_regression',
        severity: 'blocking',
        target: `${cap.width}x${cap.height} (${cap.theme}) ${bboxHint}`,
        message: `Visual regression on ${cap.width}x${cap.height} ${cap.theme}: SSIM=${Number(diff.ssim).toFixed(4)} (min ${thresholds.min_ssim}), mismatch=${Number(diff.mismatch_ratio).toFixed(4)} (max ${thresholds.max_mismatch_ratio})`,
        action: `Inspect and stabilize layout/paint inside ${bboxHint} for ${cap.width}x${cap.height} ${cap.theme} mode.`,
      });
    }
  }

  const blockingCount = fixes.filter((f) => f.severity === 'blocking').length;
  const passed = blockingCount === 0;
  const status = passed ? 'pass' : 'fail';

  return {
    passed,
    status,
    blocking_count: blockingCount,
    axe_critical_serious: axeCriticalSerious,
    cls_score: input.cls_score,
    horizontal_overflow_px: input.horizontal_overflow_px,
    anti_slop_errors: antiSlopErrors,
    sarif_errors: sarifErrors,
    min_ssim: minSsim,
    max_iterations: Math.min(thresholds.max_iterations, MAX_CRITIC_ITERATIONS),
    fixes,
    stripped_isolation_keys: strippedKeys,
    mode: 'local',
    summary: passed
      ? `PASS artifact=${input.artifact_uri} cls=${input.cls_score.toFixed(3)} overflow=${input.horizontal_overflow_px}px axe_crit_ser=0 anti_slop=0 sarif_err=0`
      : `FAIL artifact=${input.artifact_uri} blocking=${blockingCount} axe_crit_ser=${axeCriticalSerious} cls=${input.cls_score.toFixed(3)} overflow=${input.horizontal_overflow_px}px anti_slop=${antiSlopErrors} sarif_err=${sarifErrors}`,
  };
}

/**
 * Evaluates a critic payload using either deterministic offline local mode (default)
 * or host BYOK LLM API (`ATHENA_CRITIC_ENDPOINT` + bearer env) guarded by the strict
 * prompt-stripping firewall and deterministic local blocking floor.
 */
export async function evaluateCritic(rawInput, options = {}) {
  const thresholds = { ...DEFAULT_THRESHOLDS, ...(options.thresholds ?? {}) };
  const endpoint = options.endpoint ?? process.env.ATHENA_CRITIC_ENDPOINT ?? '';
  const bearerToken =
    options.bearerToken ??
    process.env.ATHENA_CRITIC_BEARER_TOKEN ??
    process.env.ATHENA_CRITIC_API_KEY ??
    '';
  const mode = options.mode ?? process.env.ATHENA_CRITIC_MODE ?? (endpoint ? 'byok' : 'local');

  const { sanitized, strippedKeys } = inspectAndSanitizeCriticInput(rawInput, {
    strict: Boolean(options.strict),
  });
  const localVerdict = evaluateCriticLocal(sanitized, thresholds);
  localVerdict.stripped_isolation_keys = strippedKeys;

  if (mode !== 'byok' || !endpoint) {
    return localVerdict;
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is unavailable for BYOK critic endpoint call');
  }

  const headers = { 'content-type': 'application/json' };
  if (bearerToken) {
    headers.authorization = `Bearer ${bearerToken}`;
  }

  const payload = {
    critic_input: sanitized,
    rubric: thresholds,
  };

  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(options.timeoutMs ?? 15_000),
  });

  if (!res.ok) {
    throw new Error(`BYOK critic endpoint returned HTTP ${res.status}`);
  }

  const remote = await res.json();
  const remoteFixes = Array.isArray(remote?.fixes) ? remote.fixes : [];
  const remotePassed = typeof remote?.passed === 'boolean' ? remote.passed : true;

  // Deterministic local blocking floor always holds regardless of BYOK response.
  const combinedFixes = [...localVerdict.fixes, ...remoteFixes];
  const passed = localVerdict.passed && remotePassed;
  const blockingCount = combinedFixes.filter((f) => f.severity === 'blocking').length;

  return {
    ...localVerdict,
    passed,
    status: passed ? 'pass' : 'fail',
    blocking_count: Math.max(blockingCount, passed ? 0 : 1),
    fixes: combinedFixes,
    mode: 'byok',
    remote_summary: typeof remote?.summary === 'string' ? remote.summary : undefined,
  };
}

async function runCli() {
  const args = process.argv.slice(2);
  let inputPath = '';
  let strict = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--input' && args[i + 1]) {
      inputPath = args[i + 1];
      i += 1;
    } else if (args[i] === '--strict') {
      strict = true;
    }
  }
  if (!inputPath) {
    console.error('Usage: node qa-driver/critic.mjs --input <critic-input.json> [--strict]');
    process.exit(2);
  }
  const raw = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
  const verdict = await evaluateCritic(raw, { strict });
  console.log(JSON.stringify(verdict, null, 2));
  process.exit(verdict.passed ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli().catch((err) => {
    console.error(err?.message ?? String(err));
    process.exit(1);
  });
}
