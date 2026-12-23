import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { capturePage, projectCompactUid } from '../capture.mjs';

const require = createRequire(import.meta.url);
const shifts = require('../shifts.cjs');

test('projectCompactUid reduces snapshot footprint by >= 18%', () => {
  const rawEnvelope = JSON.stringify({
    success: true,
    data: {
      lifecycle: {
        effectiveLaunch: {
          browserLaunched: true,
          engine: 'chrome',
          launchHash: 13652769386817852056,
        },
        launched: false,
        relaunchedBrowser: false,
        restartedBackground: false,
        restoreStatus: 'not_configured',
        reused: true,
        saveStatus: 'not_attempted',
      },
      origin: 'http://127.0.0.1:41234/',
      refs: {
        e1: { name: 'Athena Studio', role: 'heading' },
        e2: { name: 'Overview', role: 'link' },
        e3: { name: 'Run QA', role: 'button' },
        e4: { name: 'Search tokens', role: 'textbox' },
      },
      removedRefs: [],
      snapshot: [
        '- banner',
        '  - heading "Athena Studio" [level=1, ref=e1]',
        '  - navigation',
        '    - link "Overview" [ref=e2]',
        '  - main',
        '    - paragraph: Clean-room visual QA loop with deterministic layout shift checks.',
        '    - button "Run QA" [ref=e3, disabled]',
        '    - textbox "Search tokens" [ref=e4, required]',
      ].join('\n'),
    },
    error: null,
  });

  const projected = projectCompactUid(rawEnvelope);
  assert.equal(projected.entries.length, 4);
  assert.deepEqual(projected.entries[0], {
    uid: 'e1',
    role: 'heading',
    name: 'Athena Studio',
    state: 'level=1',
  });
  assert.deepEqual(projected.entries[2], {
    uid: 'e3',
    role: 'button',
    name: 'Run QA',
    state: 'disabled',
  });
  assert.ok(
    projected.reduction_pct >= 18.0,
    `expected >= 18% reduction, got ${projected.reduction_pct}%`,
  );
  assert.equal(projected.meets_target_18pct, true);
});

test('shifts.cjs computes CLS excluding hadRecentInput and detects horizontal overflow', () => {
  const clsResult = shifts.computeClsFromEntries([
    { value: 0.02, hadRecentInput: false },
    { value: 0.4, hadRecentInput: true },
    { value: 0.015, hadRecentInput: false },
  ]);
  assert.equal(clsResult.cls, 0.035);
  assert.equal(clsResult.clsPass, true);
  assert.equal(clsResult.totalShiftEntries, 3);
  assert.equal(clsResult.countedShiftEntries, 2);

  const clsFail = shifts.computeClsFromEntries([
    { value: 0.08, hadRecentInput: false },
  ]);
  assert.equal(clsFail.clsPass, false);

  const mockDoc = {
    documentElement: { clientWidth: 375, scrollWidth: 520 },
    body: { scrollWidth: 520 },
    querySelectorAll() {
      return [
        {
          tagName: 'DIV',
          id: 'hero-banner',
          className: 'wide-card overflow',
          scrollWidth: 520,
          getBoundingClientRect: () => ({ right: 520, width: 520, height: 120 }),
        },
        {
          tagName: 'P',
          id: '',
          className: 'normal',
          scrollWidth: 340,
          getBoundingClientRect: () => ({ right: 356, width: 340, height: 24 }),
        },
      ];
    },
  };

  const overflow = shifts.detectHorizontalOverflow(mockDoc, { innerWidth: 375 });
  assert.equal(overflow.clientWidth, 375);
  assert.equal(overflow.scrollWidth, 520);
  assert.equal(overflow.overflowPx, 145);
  assert.equal(overflow.hasOverflow, true);
  assert.equal(overflow.offenders.length, 1);
  assert.equal(overflow.offenders[0].selector, 'div#hero-banner.wide-card.overflow');
});

test('live loopback 4x2 browser capture detects low contrast + 375px overflow with 0 lingering PIDs', async () => {
  const defectiveHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Athena QA Defect Fixture</title>
  <style>
    body { margin: 0; padding: 16px; font-family: system-ui, sans-serif; background: #ffffff; color: #111827; }
    @media (prefers-color-scheme: dark) {
      body { background: #0f172a; color: #f8fafc; }
    }
    .low-contrast { background: #d4d4d8; color: #e4e4e7; padding: 12px; }
    .overflow-box { width: 490px; padding: 12px; border: 1px solid #334155; }
  </style>
</head>
<body>
  <header>
    <h1>Athena QA Fixture</h1>
    <nav aria-label="Primary">
      <a href="#overview">Overview</a>
      <a href="#metrics">Metrics</a>
    </nav>
  </header>
  <main>
    <p>Paragraph text for accessibility tree snapshot richness.</p>
    <button type="button">Inspect</button>
    <input type="text" aria-label="Filter results" placeholder="Filter..." />
    <div class="low-contrast">Low contrast defect text</div>
    <div class="overflow-box">Forced 490px box causing 375px horizontal overflow</div>
  </main>
</body>
</html>`;

  const srv = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      Connection: 'close',
    });
    res.end(defectiveHtml);
  });

  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  const url = `http://127.0.0.1:${port}/`;
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'athena-qa-e2e-'));

  try {
    const report = await capturePage({ url, outDir });
    assert.equal(report.success, true);
    assert.equal(report.screenshot_count, 8);
    assert.equal(report.screenshots.length, 8);

    for (const [name, pw, ph] of [
      ['375x812', 750, 1624],
      ['768x1024', 1536, 2048],
      ['1280x800', 2560, 1600],
      ['1440x900', 2880, 1800],
    ]) {
      for (const theme of ['light', 'dark']) {
        const shot = report.screenshots.find((s) => s.viewport === name && s.theme === theme);
        assert.ok(shot, `missing ${name} ${theme} screenshot`);
        assert.equal(shot.dpr, 2);
        assert.equal(shot.pixel_width, pw);
        assert.equal(shot.pixel_height, ph);
      }
    }
    assert.equal(report.shifts.matrix.length, 8);

    for (const shot of report.screenshots) {
      assert.ok(fs.existsSync(shot.path), `missing PNG ${shot.path}`);
      assert.ok(shot.bytes > 100, `empty PNG ${shot.path}`);
    }

    assert.ok(
      report.uid_projection.reduction_pct >= 18.0,
      `expected >= 18% uid reduction, got ${report.uid_projection.reduction_pct}%`,
    );

    // Must detect injected color-contrast defect via axe-core
    const contrastHit = report.a11y.violations.some((v) => v.id === 'color-contrast');
    assert.equal(contrastHit, true, 'expected axe-core to detect color-contrast defect');

    // Must detect injected 375px horizontal overflow
    assert.equal(report.shifts.overflow_375px.hasOverflow, true);
    assert.ok(report.shifts.overflow_375px.overflowPx >= 100);
    assert.ok(report.shifts.overflow_375px.offenders.length >= 1);

    // Must leave 0 lingering spawned Chrome/agent-browser processes
    assert.deepEqual(report.teardown.lingering_spawned_pids, []);
    assert.equal(report.teardown.lingering_count, 0);
  } finally {
    srv.closeAllConnections?.();
    srv.close();
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('capturePage rejects non-loopback proxyServer before launching browser', async () => {
  await assert.rejects(
    () => capturePage({ url: 'http://127.0.0.1:9/', proxyServer: 'evil.example.com:8080' }),
    /Invalid --proxy-server/i,
  );
  await assert.rejects(
    () => capturePage({ url: 'http://127.0.0.1:9/', proxyServer: '127.0.0.1:0' }),
    /Invalid --proxy-server/i,
  );
  await assert.rejects(
    () => capturePage({ url: 'http://127.0.0.1:9/', proxyServer: '127.0.0.1:70000' }),
    /Invalid --proxy-server/i,
  );
});

test('capturePage catches horizontal overflow occurring ONLY in 375x812 dark mode', async () => {
  const darkOnlyOverflowHtml = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Dark Overflow</title>
<style>
  body { margin: 0; font-family: sans-serif; }
  .box { width: 100%; }
  @media (prefers-color-scheme: dark) {
    .box { width: 520px; }
  }
</style></head>
<body><main><div class="box">Mobile dark overflow probe</div></main></body></html>`;
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', Connection: 'close' });
    res.end(darkOnlyOverflowHtml);
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'athena-qa-dark-'));
  try {
    const report = await capturePage({ url: `http://127.0.0.1:${srv.address().port}/`, outDir });
    const dark375 = report.shifts.matrix.find((m) => m.viewport === '375x812' && m.theme === 'dark');
    const light375 = report.shifts.matrix.find((m) => m.viewport === '375x812' && m.theme === 'light');
    assert.equal(light375.hasOverflow, false);
    assert.equal(dark375.hasOverflow, true);
    assert.ok(report.shifts.overflow_375px.overflowPx >= 100);
    assert.ok(report.shifts.max_overflow_px >= 100);
    assert.equal(report.teardown.lingering_count, 0);
  } finally {
    srv.closeAllConnections?.();
    srv.close();
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
