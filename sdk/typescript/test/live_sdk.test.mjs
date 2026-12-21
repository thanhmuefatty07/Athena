import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  AthenaAuthError,
  AthenaClient,
  AthenaHttpError,
  signWebhookPayload,
  verifyWebhookSignature,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');

function findAthenadBin() {
  const override = (process.env.ATHENAD_BIN || '').trim();
  if (override) {
    if (fs.existsSync(override)) return override;
    throw new Error(`ATHENAD_BIN does not exist: ${override}`);
  }
  const candidates = [
    path.join(REPO_ROOT, 'crates/target/release/athenad'),
    path.join(REPO_ROOT, 'crates/target/debug/athenad'),
  ].filter((p) => fs.existsSync(p));
  if (candidates.length === 0) {
    throw new Error('compiled athenad binary not found; build crates/athena-gateway or set ATHENAD_BIN');
  }
  candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  return candidates[0];
}

function freeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForPort(port, proc, stderrChunks, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`athenad exited early (${proc.exitCode}): ${stderrChunks.join('')}`);
    }
    const ok = await new Promise((resolve) => {
      const sock = net.connect(port, '127.0.0.1');
      sock.once('connect', () => {
        sock.destroy();
        resolve(true);
      });
      sock.once('error', () => {
        sock.destroy();
        resolve(false);
      });
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`athenad did not listen on 127.0.0.1:${port} within ${timeoutMs}ms`);
}

describe('athena-js webhook verification (unit)', () => {
  it('verifies valid signatures and rejects wrong secret, tampered body, skew, and malformed headers', () => {
    const secret = 'athena-ts-webhook-secret-32-bytes!!';
    const body = '{"event":"crawl.completed","id":"job-ts-1","completed":2}';
    const now = 1_770_000_000;
    const hdr = signWebhookPayload(secret, now - 15, body);

    assert.equal(verifyWebhookSignature(secret, hdr, body, { nowUnixS: now, maxSkewSecs: 300 }), true);
    assert.equal(
      verifyWebhookSignature(secret, hdr.replace('v1=', 'v1=').toUpperCase().replace('T=', 't=').replace('V1=', 'v1='), body, {
        nowUnixS: now,
      }),
      true,
    );
    assert.equal(verifyWebhookSignature('wrong-secret-at-least-16b!!', hdr, body, { nowUnixS: now }), false);
    assert.equal(verifyWebhookSignature(secret, hdr, `${body} `, { nowUnixS: now }), false);
    assert.equal(verifyWebhookSignature(secret, hdr, body, { nowUnixS: now + 450, maxSkewSecs: 300 }), false);
    assert.equal(
      verifyWebhookSignature(secret, signWebhookPayload(secret, now + 600, body), body, {
        nowUnixS: now,
        maxSkewSecs: 300,
      }),
      false,
    );
    for (const bad of ['', 't=123', `v1=${'a'.repeat(64)}`, `t=abc,v1=${'a'.repeat(64)}`, 't=1,v1=short']) {
      assert.equal(verifyWebhookSignature(secret, bad, body, { nowUnixS: now }), false);
    }
    // Non-finite nowUnixS (NaN / Infinity) MUST fail closed instead of bypassing replay check
    const ancient = signWebhookPayload(secret, 1000, body);
    assert.equal(verifyWebhookSignature(secret, ancient, body, { nowUnixS: Number.NaN }), false);
    assert.equal(verifyWebhookSignature(secret, ancient, body, { nowUnixS: Number.POSITIVE_INFINITY }), false);
    assert.throws(() => signWebhookPayload(secret, -1, body));
  });
});

describe('athena-js live E2E against compiled athenad', () => {
  const hmacSecret = 'athena-ts-sdk-live-hmac-secret-32b!!';
  const staticBearer = 'athena-ts-sdk-static-bearer-token-32!';
  let proc = null;
  let port = 0;
  let baseUrl = '';

  before(async () => {
    port = await freeLoopbackPort();
    baseUrl = `http://127.0.0.1:${port}`;
    const bin = findAthenadBin();
    const stderrChunks = [];
    proc = spawn(
      bin,
      [
        '--bind',
        `127.0.0.1:${port}`,
        '--allowed-host',
        `127.0.0.1:${port}`,
        '--auth-secret-env',
        'ATHENA_TS_SDK_SECRET',
        '--bearer-token-env',
        'ATHENA_TS_SDK_BEARER',
        '--skills-root',
        REPO_ROOT,
      ],
      {
        env: {
          ...process.env,
          ATHENA_TS_SDK_SECRET: hmacSecret,
          ATHENA_TS_SDK_BEARER: staticBearer,
        },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    );
    proc.stderr.on('data', (d) => stderrChunks.push(d.toString('utf8')));
    await waitForPort(port, proc, stderrChunks);
  });

  after(async () => {
    if (proc && proc.exitCode === null) {
      proc.kill('SIGTERM');
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {
            // already exited
          }
          resolve();
        }, 5000);
        proc.once('exit', () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  });

  it('supports HMAC Bearer, static Bearer, tenant header auth, and rejects invalid credentials with AthenaAuthError', async () => {
    const hmacClient = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-hmac' });
    const h1 = await hmacClient.health();
    assert.equal(h1.success, true);
    assert.equal(h1.status, 'ok');

    const bearerClient = new AthenaClient({ baseUrl, bearerToken: staticBearer });
    const h2 = await bearerClient.health();
    assert.equal(h2.success, true);

    const hdrClient = new AthenaClient({
      baseUrl,
      hmacSecret,
      tenantId: 'ts-hdr',
      authMode: 'tenant_header',
    });
    const h3 = await hdrClient.health();
    assert.equal(h3.success, true);

    const unauth = new AthenaClient({ baseUrl });
    await assert.rejects(() => unauth.health(), (err) => err instanceof AthenaAuthError && err.statusCode === 401);
    await assert.rejects(() => unauth.openapi(), (err) => err instanceof AthenaAuthError && err.statusCode === 401);

    const wrong = new AthenaClient({
      baseUrl,
      hmacSecret: 'wrong-secret-at-least-16-bytes!!',
      tenantId: 'ts-bad',
    });
    await assert.rejects(() => wrong.health(), (err) => err instanceof AthenaAuthError && err.statusCode === 401);
  });

  it('fetches OpenAPI 3.1.0, /llms.txt, /auth.md, and UTCP manual', async () => {
    const client = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-discovery' });
    const spec = await client.openapi();
    assert.equal(spec.openapi, '3.1.0');
    assert.ok(spec.paths['/v2/crawl/{id}']);
    assert.ok(spec.paths['/v2/extract']);
    assert.ok(spec.paths['/v2/map']);
    assert.ok(spec.paths['/v2/search']);
    assert.ok(spec.paths['/mcp']);

    const llms = await client.llmsTxt();
    assert.match(llms, /Athena Omega Gateway/);

    const auth = await client.authMd();
    assert.match(auth, /X-Athena-Signature/);

    const utcp = await client.utcpManual();
    const names = new Set(utcp.tools.map((t) => t.name));
    for (const expected of ['athena_extract', 'athena_scrape', 'athena_map', 'athena_crawl', 'athena_search', 'athena_health']) {
      assert.ok(names.has(expected), `UTCP missing ${expected}`);
    }
  });

  it('extracts HTML + JSON Schema and binary Uint8Array CSV via content_base64', async () => {
    const client = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-extract' });
    const html =
      '<!doctype html><html lang="en"><head><title>TS SDK Test</title>' +
      '<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Athena JS","version":"0.1.0"}</script>' +
      '</head><body><main><h1>Athena JS</h1><p>Zero-dependency TypeScript client.</p></main></body></html>';

    const res = await client.extract({
      html,
      baseUrl: 'https://docs.example.org/ts-sdk',
      formats: ['markdown', 'toon'],
      schema: {
        type: 'object',
        properties: { name: { type: 'string' }, version: { type: 'string' } },
        required: ['name'],
      },
      extractionMode: 'deterministic',
    });
    assert.equal(res.success, true);
    assert.equal(res.data.schema_valid, true);
    assert.equal(res.data.extracted.name, 'Athena JS');

    const csvBytes = new TextEncoder().encode('col_a,col_b\nalpha,42\nbeta,99\n');
    const binRes = await client.extract({
      contentBytes: csvBytes,
      contentType: 'text/csv',
      filename: 'data.csv',
      formats: ['markdown', 'toon'],
    });
    assert.equal(binRes.success, true);
    assert.equal(binRes.data.metadata.documentFormat, 'csv');
    assert.match(binRes.data.markdown, /alpha/);
  });

  it('streams live AG-UI SSE events via AsyncGenerator streamAgUi', async () => {
    const client = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-agui' });
    const events = [];
    for await (const evt of client.streamAgUi({
      html: '<!doctype html><html lang="en"><body><main><h1>Streamed Doc</h1><p>Live SSE frame verification.</p></main></body></html>',
      baseUrl: 'https://docs.example.org/stream',
      formats: ['markdown'],
    })) {
      events.push(evt);
    }
    const types = events.map((e) => e.type);
    assert.ok(types.includes('RUN_STARTED'), `missing RUN_STARTED in ${types}`);
    assert.ok(types.includes('STEP_STARTED'), `missing STEP_STARTED in ${types}`);
    assert.ok(types.includes('TOOL_CALL_START'), `missing TOOL_CALL_START in ${types}`);
    assert.ok(types.includes('TOOL_CALL_RESULT'), `missing TOOL_CALL_RESULT in ${types}`);
    assert.ok(types.includes('RUN_FINISHED'), `missing RUN_FINISHED in ${types}`);
    assert.equal(types[0], 'RUN_STARTED');
    assert.equal(types[types.length - 1], 'RUN_FINISHED');

    // Early break and mid-stream AbortSignal must cancel stream cleanly without hanging
    const ac = new AbortController();
    let seen = 0;
    let abortedCaught = false;
    try {
      for await (const _evt of client.streamAgUi(
        {
          html: '<!doctype html><html lang="en"><body><main><h1>Abort Probe</h1><p>Testing mid-stream abort.</p></main></body></html>',
          baseUrl: 'https://docs.example.org/abort',
        },
        { signal: ac.signal },
      )) {
        seen += 1;
        if (seen === 1) ac.abort();
      }
    } catch {
      abortedCaught = true;
    }
    assert.ok(seen >= 1, 'should receive at least first SSE frame before abort');
    assert.ok(abortedCaught || seen < events.length, 'mid-stream abort should stop full stream');

    // Case-insensitive defaultHeaders must not emit duplicate Authorization header
    const ciClient = new AthenaClient({
      baseUrl,
      bearerToken: staticBearer,
      defaultHeaders: { authorization: 'Bearer stale-duplicate' },
    });
    const ciHealth = await ciClient.health();
    assert.equal(ciHealth.success, true);
  });

  it('surfaces SSRF 403, missing crawl job 404, and unconfigured search 501 cleanly', async () => {
    const client = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-routes' });
    await assert.rejects(
      () => client.scrape({ url: 'http://127.0.0.1:9/secret' }),
      (err) => err instanceof AthenaAuthError && err.statusCode === 403,
    );
    await assert.rejects(
      () => client.map({ url: 'http://169.254.169.254/latest/meta-data/' }),
      (err) => err instanceof AthenaAuthError && err.statusCode === 403,
    );
    await assert.rejects(
      () => client.crawl({ url: 'http://127.0.0.1:9/root', limit: 2 }),
      (err) => err instanceof AthenaAuthError && err.statusCode === 403,
    );
    await assert.rejects(
      () => client.crawlAsync({ url: 'http://127.0.0.1:9/root', limit: 2 }),
      (err) => err instanceof AthenaAuthError && err.statusCode === 403,
    );
    await assert.rejects(
      () => client.getCrawlJob('00000000-0000-4000-8000-000000000000'),
      (err) => err instanceof AthenaHttpError && err.statusCode === 404,
    );
    await assert.rejects(
      () => client.cancelCrawlJob('00000000-0000-4000-8000-000000000000'),
      (err) => err instanceof AthenaHttpError && err.statusCode === 404,
    );
    await assert.rejects(
      () => client.search({ query: 'athena omega' }),
      (err) => err instanceof AthenaHttpError && err.statusCode === 501,
    );
  });

  it('wave6 B1 Vietnamese Unicode NFC and multi-tier table extraction', async () => {
    const client = new AthenaClient({ baseUrl, hmacSecret, tenantId: 'ts-b1-vi' });
    const html =
      '<html><body><h1>Báo cáo điện toán đám mây</h1>' +
      '<p>Món phở Hà Nội: pho\u031b\u0309 và đie\u0323\u0302n toa\u0301n.</p>' +
      '<table><thead>' +
      '<tr><th rowspan="2">Khu vực</th><th colspan="2">Độ trễ</th></tr>' +
      '<tr><th>p50</th><th>p95</th></tr>' +
      '</thead><tbody>' +
      '<tr><td>Hà Nội</td><td>12.5 ms</td><td>24.0 ms</td></tr>' +
      '</tbody></table></body></html>';
    const res = await client.extract({
      html,
      baseUrl: 'https://docs.example.org/vi-b1',
      formats: ['markdown', 'toon'],
      schema: {
        type: 'object',
        properties: {
          'Khu vực': { type: 'string' },
          'Độ trễ > p50': { type: 'string' },
        },
        required: ['Khu vực'],
      },
      extractionMode: 'deterministic',
      onlyMainContent: false,
    });
    assert.equal(res.success, true);
    assert.ok(res.data.markdown.includes('điện toán'));
    assert.ok(res.data.markdown.includes('phở'));
    assert.ok(res.data.markdown.includes('Hà Nội'));
    assert.ok(res.data.markdown.includes('12.5 ms'));
    assert.equal(res.data.schema_valid, true);
    assert.equal(res.data.extracted['Khu vực'], 'Hà Nội');
    assert.ok(String(res.data.extracted['Độ trễ > p50'] || '').includes('12.5 ms'));
    assert.ok(typeof res.data.toon === 'string' && res.data.toon.includes('phở') && res.data.toon.includes('điện toán'));
  });
});
