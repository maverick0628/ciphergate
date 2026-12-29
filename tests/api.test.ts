import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import Fastify from 'fastify';
import { createTestEnv } from './helpers.js';
import { SqliteStorage } from '../src/storage/sqlite.js';
import { SecretCache } from '../src/core/cache.js';
import { AuthManager } from '../src/core/auth.js';
import { AuditLogger } from '../src/core/audit.js';
import { SecretsService } from '../src/core/secrets-service.js';
import { deriveKey } from '../src/storage/crypto.js';
import { registerAuth, resetRateLimitState } from '../src/api/middleware.js';
import { registerRoutes } from '../src/api/routes.js';
import { loadConfig } from '../src/config.js';
import { handleToolCall } from '../src/mcp/tools.js';

async function createTestApp() {
  const env = createTestEnv();
  const storage = new SqliteStorage(env.dbPath);
  const salt = randomBytes(16);
  storage.setSalt(salt);
  const keyContent = readFileSync(env.keyfilePath);
  const key = await deriveKey(keyContent, salt);
  const cache = new SecretCache(300);
  const auth = new AuthManager(storage);
  const audit = new AuditLogger(storage, { enabled: false, url: '', topic: '' });
  const service = new SecretsService(storage, key, cache, audit);

  const app = Fastify({ logger: false });
  registerAuth(app, auth, audit);
  registerRoutes(app, service, auth, loadConfig(), Date.now());

  // Create admin and reader consumers for tests
  const { apiKey: adminKey } = auth.createConsumer('admin', 'admin');
  const { apiKey: readerKey } = auth.createConsumer('reader', 'reader');

  return { app, storage, service, auth, adminKey, readerKey, env };
}

describe('REST API', () => {
  let ctx: Awaited<ReturnType<typeof createTestApp>>;

  beforeEach(async () => {
    resetRateLimitState();
    ctx = await createTestApp();
  });

  afterEach(async () => {
    await ctx.app.close();
    ctx.env.cleanup();
  });

  // ── Health ────────────────────────────────────────────────────────────────

  it('GET /health — 200 without auth', async () => {
    const res = await ctx.app.inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.status).toBe('healthy');
    expect(body.timestamp).toBeDefined();
  });

  // ── Auth ──────────────────────────────────────────────────────────────────

  it('GET /v1/secret/:name — 401 without auth header', async () => {
    const res = await ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT' });
    expect(res.statusCode).toBe(401);
    const body = res.json();
    expect(body.error).toBe('unauthorized');
  });

  it('GET /v1/secret/:name — 401 with expired key', async () => {
    // Create a secret the reader can access
    const { apiKey: expiredKey } = ctx.auth.createConsumer('expired-user', 'reader', undefined, '2020-01-01T00:00:00Z');
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/TEST_KEY',
      headers: { authorization: `Bearer ${expiredKey}` },
    });
    expect(res.statusCode).toBe(401);
    const body = res.json();
    expect(body.error).toBe('key_expired');
    expect(body.message).toContain('2020-01-01T00:00:00Z');
  });

  // ── Secret CRUD ───────────────────────────────────────────────────────────

  describe.each(['POST', 'PUT'] as const)('%s consumers validation', (method) => {
    it.each([
      { label: 'string', consumers: 'reader-extra' },
      { label: 'null', consumers: null },
      { label: 'number', consumers: 42 },
      { label: 'boolean', consumers: false },
      { label: 'object', consumers: { reader: true } },
      { label: 'non-string entry', consumers: ['reader', 42] },
      { label: 'null entry', consumers: [null] },
      { label: 'nested array', consumers: [['reader']] },
      { label: 'empty entry', consumers: [''] },
      { label: 'whitespace entry', consumers: [' \t'] },
    ])('rejects $label without storing the write or exposing its value', async ({ consumers }) => {
      const name = 'VALIDATE_CONSUMERS';
      if (method === 'PUT') {
        ctx.service.createSecret({ name, value: 'synthetic-original', consumers: ['other'], tags: [] }, 'admin', 'test');
      }
      const before = ctx.storage.getSecret(name);
      const history = ctx.storage.getSecretHistory(name);
      const value = 'synthetic-rejected-secret-value';
      const res = await ctx.app.inject({
        method,
        url: method === 'POST' ? '/v1/secret' : `/v1/secret/${name}`,
        headers: { authorization: `Bearer ${ctx.adminKey}` },
        payload: { name, value, consumers },
      });

      expect(res.statusCode).toBe(400);
      expect(res.json()).toEqual({ error: 'bad_request', message: 'consumers must be an array of non-empty strings' });
      expect(res.body).not.toContain(value);
      expect(res.body).not.toContain('reader-extra');
      expect(ctx.storage.getSecret(name)).toEqual(before);
      expect(ctx.storage.getSecretHistory(name)).toEqual(history);
    });

    it.each([
      { label: 'omitted', consumers: undefined },
      { label: 'empty array', consumers: [] },
      { label: 'string array', consumers: ['reader', 'other'] },
      { label: 'similar consumer name', consumers: ['reader-extra'] },
      { label: 'untrimmed name', consumers: [' reader '] },
    ])('preserves $label and metadata-only update semantics', async ({ consumers }) => {
      const name = 'VALID_CONSUMERS';
      const value = 'synthetic-current-secret-value';
      if (method === 'PUT') {
        ctx.service.createSecret({ name, value: 'synthetic-old-value', consumers: ['reader'], tags: [] }, 'admin', 'test');
        ctx.service.updateSecret(name, { value }, 'admin', 'test');
      }
      const before = ctx.storage.getSecret(name);
      const history = ctx.storage.getSecretHistory(name);
      const res = await ctx.app.inject({
        method,
        url: method === 'POST' ? '/v1/secret' : `/v1/secret/${name}`,
        headers: { authorization: `Bearer ${ctx.adminKey}` },
        payload: { name, ...(method === 'POST' ? { value } : {}), consumers, description: 'edited' },
      });

      expect(res.statusCode).toBe(method === 'POST' ? 201 : 200);
      const after = ctx.storage.getSecret(name)!;
      const expectedConsumers = consumers ?? (method === 'POST' ? [] : ['reader']);
      expect(after.consumers).toEqual(expectedConsumers);
      expect(after.description).toBe('edited');
      if (before) {
        expect(after.value_enc).toEqual(before.value_enc);
        expect(after.iv).toEqual(before.iv);
        expect(after.auth_tag).toEqual(before.auth_tag);
        expect(after.version).toBe(before.version);
        expect(ctx.storage.getSecretHistory(name)).toEqual(history);
      }

      const read = await ctx.app.inject({
        method: 'GET', url: `/v1/secret/${name}`,
        headers: { authorization: `Bearer ${ctx.adminKey}` },
      });
      expect(read.statusCode).toBe(200);
      expect(read.json().value).toBe(value);
      const reader = await ctx.app.inject({
        method: 'GET', url: `/v1/secret/${name}`,
        headers: { authorization: `Bearer ${ctx.readerKey}` },
      });
      expect(reader.statusCode).toBe(expectedConsumers.includes('reader') ? 200 : 403);
    });

    it.each(['anonymous', 'reader'] as const)('retains authorization for %s writes', async (actor) => {
      const name = 'PROTECTED_CONSUMERS';
      if (method === 'PUT') {
        ctx.service.createSecret({ name, value: 'synthetic-original', consumers: [], tags: [] }, 'admin', 'test');
      }
      const before = ctx.storage.getSecret(name);
      const res = await ctx.app.inject({
        method,
        url: method === 'POST' ? '/v1/secret' : `/v1/secret/${name}`,
        headers: actor === 'reader' ? { authorization: `Bearer ${ctx.readerKey}` } : {},
        payload: { name, value: 'synthetic-unauthorized-value', consumers: 'reader-extra' },
      });
      expect(res.statusCode).toBe(actor === 'reader' ? 403 : 401);
      expect(ctx.storage.getSecret(name)).toEqual(before);
    });
  });

  it('POST /v1/secret — admin creates a secret (201)', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'TEST_KEY', value: 'super-secret-value', consumers: ['reader'], tags: ['test'] },
    });
    expect(res.statusCode).toBe(201);
    const body = res.json();
    expect(body.name).toBe('TEST_KEY');
    expect(body.version).toBe(1);
  });

  it('POST /v1/secret — reader gets 403', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.readerKey}`, 'content-type': 'application/json' },
      payload: { name: 'TEST_KEY', value: 'value', consumers: ['reader'], tags: [] },
    });
    expect(res.statusCode).toBe(403);
  });

  it('GET /v1/secret/:name — 200 with valid key, correct response shape', async () => {
    // Create secret as admin
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'TEST_KEY', value: 'super-secret-value-long', consumers: ['reader'], tags: ['test'] },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/TEST_KEY',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.name).toBe('TEST_KEY');
    expect(body.value).toBe('super-secret-value-long');
    expect(body.masked).toBeDefined();
    expect(body.version).toBe(1);
    expect(body.updated_at).toBeDefined();
  });

  it('GET /v1/secret/:name — 403 unauthorized consumer', async () => {
    // Create a secret that reader can NOT access
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'PRIVATE_KEY', value: 'secret-value', consumers: ['other-consumer'], tags: [] },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/PRIVATE_KEY',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(403);
    const body = res.json();
    expect(body.error).toBe('access_denied');
  });

  it('GET /v1/secret/:name — 404 for nonexistent', async () => {
    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/NONEXISTENT',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(res.statusCode).toBe(404);
  });

  it('PUT /v1/secret/:name — admin updates secret', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'UPDATE_ME', value: 'original-value', consumers: ['reader'], tags: [] },
    });

    const res = await ctx.app.inject({
      method: 'PUT',
      url: '/v1/secret/UPDATE_ME',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { value: 'updated-value' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.name).toBe('UPDATE_ME');
    expect(body.version).toBe(2);
  });

  it('DELETE /v1/secret/:name — admin deletes', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'DELETE_ME', value: 'to-be-deleted', consumers: [], tags: [] },
    });

    const deleteRes = await ctx.app.inject({
      method: 'DELETE',
      url: '/v1/secret/DELETE_ME',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(deleteRes.statusCode).toBe(204);

    // Confirm it's gone
    const getRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/DELETE_ME',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(getRes.statusCode).toBe(404);
  });

  // ── List ──────────────────────────────────────────────────────────────────

  it('GET /v1/secrets — list with tag filter', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'SECRET_A', value: 'val-a', consumers: ['reader'], tags: ['test'] },
    });
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'SECRET_B', value: 'val-b', consumers: ['reader'], tags: ['prod'] },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secrets?tag=test',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.secrets).toHaveLength(1);
    expect(body.secrets[0].name).toBe('SECRET_A');
  });

  // ── Batch ─────────────────────────────────────────────────────────────────

  it('POST /v1/secrets/batch — returns secrets + missing + denied', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'BATCH_A', value: 'batch-a-value', consumers: ['reader'], tags: [] },
    });
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'BATCH_B', value: 'batch-b-value', consumers: ['other'], tags: [] },
    });

    const res = await ctx.app.inject({
      method: 'POST',
      url: '/v1/secrets/batch',
      headers: { authorization: `Bearer ${ctx.readerKey}`, 'content-type': 'application/json' },
      payload: { names: ['BATCH_A', 'BATCH_B', 'BATCH_MISSING'] },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.secrets).toHaveLength(1);
    expect(body.secrets[0].name).toBe('BATCH_A');
    expect(body.missing).toContain('BATCH_MISSING');
    expect(body.denied).toContain('BATCH_B');
  });

  // ── Env ───────────────────────────────────────────────────────────────────

  it('GET /v1/env?tag=test — returns text/plain dotenv format', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'ENV_VAR', value: 'my-env-value', consumers: ['reader'], tags: ['test'] },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/env?tag=test',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/plain/);
    expect(res.payload).toContain('ENV_VAR=my-env-value');
  });

  // ── Cache ─────────────────────────────────────────────────────────────────

  it('POST /v1/cache/refresh — admin only', async () => {
    const adminRes = await ctx.app.inject({
      method: 'POST',
      url: '/v1/cache/refresh',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(adminRes.statusCode).toBe(200);

    const readerRes = await ctx.app.inject({
      method: 'POST',
      url: '/v1/cache/refresh',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(readerRes.statusCode).toBe(403);
  });

  // ── Audit ─────────────────────────────────────────────────────────────────

  it('GET /v1/audit — admin only', async () => {
    const adminRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/audit',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(adminRes.statusCode).toBe(200);
    const body = adminRes.json();
    expect(Array.isArray(body.entries)).toBe(true);

    const readerRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/audit',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(readerRes.statusCode).toBe(403);
  });

  // ── Rotation Report ───────────────────────────────────────────────────────

  it('GET /v1/rotation-report — admin only', async () => {
    const adminRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/rotation-report',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(adminRes.statusCode).toBe(200);
    const body = adminRes.json();
    expect(body).toHaveProperty('due');
    expect(body).toHaveProperty('overdue');
    expect(body).toHaveProperty('ok');

    const readerRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/rotation-report',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(readerRes.statusCode).toBe(403);
  });

  // ── History ───────────────────────────────────────────────────────────────

  it('GET /v1/secret/:name/history — refuses a consumer without a grant', async () => {
    ctx.service.createSecret({ name: 'HIST_PRIVATE', value: 'v', consumers: [], tags: [] }, 'admin', 'test');
    const url = '/v1/secret/HIST_PRIVATE/history';
    const denied = await ctx.app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${ctx.readerKey}` } });
    expect(denied.statusCode).toBe(403);
    expect(denied.json().history).toBeUndefined();

    ctx.service.updateSecret('HIST_PRIVATE', { consumers: ['reader'] }, 'admin', 'test');
    const granted = await ctx.app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${ctx.readerKey}` } });
    expect(granted.statusCode).toBe(200);
  });

  it('GET /v1/secret/:name/history — 404 for a missing secret', async () => {
    const res = await ctx.app.inject({
      method: 'GET', url: '/v1/secret/NO_SUCH/history', headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(res.statusCode).toBe(404);
  });

  it.each(['PUT', 'DELETE'] as const)('%s /v1/secret/:name — 404 for a missing secret', async (method) => {
    const res = await ctx.app.inject({
      method, url: '/v1/secret/NO_SUCH', headers: { authorization: `Bearer ${ctx.adminKey}` },
      payload: method === 'PUT' ? { value: 'x' } : undefined,
    });
    expect(res.statusCode).toBe(404);
  });

  it.each(['abc', '0', '-1', '1.5'])('GET /v1/audit?limit=%s — 400', async (limit) => {
    const res = await ctx.app.inject({
      method: 'GET', url: `/v1/audit?limit=${limit}`, headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(res.statusCode).toBe(400);
  });

  it('GET /v1/env — quotes a multi-line value and leaves the others as stored', async () => {
    ctx.service.createSecret({ name: 'ENV_A_PEM', value: "L1\nEVIL=1\nit's", consumers: ['reader'], tags: [] }, 'admin', 'test');
    ctx.service.createSecret({ name: 'ENV_B_PLAIN', value: 'a b$c"d', consumers: ['reader'], tags: [] }, 'admin', 'test');
    const res = await ctx.app.inject({
      method: 'GET', url: '/v1/env', headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.body).toBe(`ENV_A_PEM='L1\nEVIL=1\nit'\\''s'\nENV_B_PLAIN=a b$c"d\n`);
    expect(ctx.storage.getAuditLog({}).some(e => e.ip_address === 'internal')).toBe(false);
  });

  it('GET /v1/secret/:name/history — version history', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'HIST_KEY', value: 'v1-value', consumers: ['reader'], tags: [] },
    });
    await ctx.app.inject({
      method: 'PUT',
      url: '/v1/secret/HIST_KEY',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { value: 'v2-value' },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/HIST_KEY/history',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.name).toBe('HIST_KEY');
    expect(body.current_version).toBe(2);
    expect(body.history).toHaveLength(1);
    expect(body.history[0].version).toBe(1);
  });

  it('GET /v1/secret/:name?version=1 — specific version with is_current: false', async () => {
    await ctx.app.inject({
      method: 'POST',
      url: '/v1/secret',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { name: 'VER_KEY', value: 'original-long-value', consumers: ['reader'], tags: [] },
    });
    await ctx.app.inject({
      method: 'PUT',
      url: '/v1/secret/VER_KEY',
      headers: { authorization: `Bearer ${ctx.adminKey}`, 'content-type': 'application/json' },
      payload: { value: 'updated-long-value' },
    });

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/v1/secret/VER_KEY?version=1',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.value).toBe('original-long-value');
    expect(body.version).toBe(1);
    expect(body.is_current).toBe(false);
  });

  // ── Status ────────────────────────────────────────────────────────────────

  it('GET /v1/status — admin only, includes version field', async () => {
    const adminRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/status',
      headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(adminRes.statusCode).toBe(200);
    const body = adminRes.json();
    expect(body.version).toBeDefined();
    expect(body.uptime_seconds).toBeGreaterThanOrEqual(0);
    expect(body.secrets).toBeDefined();
    expect(body.consumers).toBeDefined();
    expect(body.cache).toBeDefined();

    const readerRes = await ctx.app.inject({
      method: 'GET',
      url: '/v1/status',
      headers: { authorization: `Bearer ${ctx.readerKey}` },
    });
    expect(readerRes.statusCode).toBe(403);
  });

  // ── Auth-failure lockout ──────────────────────────────────────────────────

  it('a stale key retried past the limit is locked, and a good key from the same IP still works', async () => {
    const get = (key: string) =>
      ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT', headers: { authorization: `Bearer ${key}` } });

    for (let i = 0; i < 6; i++) expect((await get('stale-key')).statusCode).toBe(401);
    expect((await get('stale-key')).statusCode).toBe(429);

    const good = await get(ctx.adminKey);
    expect(good.statusCode).not.toBe(429);
    expect(good.statusCode).not.toBe(401);
  });

  it('distinct bad keys past the limit still lock the IP for every key', async () => {
    const get = (key: string) =>
      ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT', headers: { authorization: `Bearer ${key}` } });

    for (let i = 0; i < 6; i++) expect((await get(`guess-${i}`)).statusCode).toBe(401);
    expect((await get(ctx.adminKey)).statusCode).toBe(429);
  });

  it('expired and revoked keys lock only themselves, never the IP', async () => {
    const get = (key: string) =>
      ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT', headers: { authorization: `Bearer ${key}` } });

    const stale: string[] = [];
    for (let i = 0; i < 4; i++) {
      stale.push(ctx.auth.createConsumer(`expired-${i}`, 'reader', undefined, '2020-01-01T00:00:00Z').apiKey);
    }
    for (let i = 0; i < 4; i++) {
      stale.push(ctx.auth.createConsumer(`revoked-${i}`, 'reader').apiKey);
      ctx.storage.revokeConsumer(`revoked-${i}`);
    }
    for (const key of stale) expect((await get(key)).statusCode).toBe(401);

    const good = await get(ctx.adminKey);
    expect(good.statusCode).not.toBe(429);
    expect(good.statusCode).not.toBe(401);
  });

  it('a locked IP answers 429 even for a key that is not itself locked', async () => {
    const get = (key: string) =>
      ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT', headers: { authorization: `Bearer ${key}` } });

    for (let i = 0; i < 6; i++) await get(`guess-${i}`);
    const res = await get('never-seen-key');
    expect(res.statusCode).toBe(429);
    expect(res.json().message).not.toContain('with this API key');
  });

  it('MCP get_env selects the same secrets hidden as revealed', async () => {
    for (const [name, tags] of [['ENV_ONE', ['t']], ['ENV_TWO', ['t']], ['ENV_THREE', []]] as Array<[string, string[]]>) {
      ctx.service.createSecret({ name, value: 'v', consumers: ['reader'], tags }, 'admin', 'test');
    }
    const url = await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    const selected = async (args: Record<string, unknown>) =>
      (await handleToolCall('get_env', args, url, ctx.readerKey)).split('\n').filter(Boolean).map((line) => line.split('=')[0]);
    for (const [args, expected] of [
      [{}, ['ENV_ONE', 'ENV_THREE', 'ENV_TWO']],
      [{ names: [] }, ['ENV_ONE', 'ENV_THREE', 'ENV_TWO']],
      [{ names: [' ENV_ONE '] }, ['ENV_ONE']],
      [{ names: ['ENV_ONE, ENV_TWO', 'NO_SUCH'] }, ['ENV_ONE', 'ENV_TWO']],
      [{ names: [','] }, []],
      [{ names: ['ENV_ONE', 'ENV_THREE'], tag: 't' }, ['ENV_ONE']],
    ] as Array<[Record<string, unknown>, string[]]>) {
      expect((await selected(args)).sort()).toEqual(expected);
      expect((await selected({ ...args, reveal: true })).sort()).toEqual(expected);
    }
  });

  it('records invalid, expired and revoked keys without storing the key', async () => {
    const expired = ctx.auth.createConsumer('old-job', 'reader', undefined, '2020-01-01T00:00:00.000Z').apiKey;
    const revoked = ctx.auth.createConsumer('gone-job', 'reader').apiKey;
    ctx.storage.revokeConsumer('gone-job');
    const keys = ['not-a-real-key', expired, revoked];
    for (const key of keys) {
      const res = await ctx.app.inject({ method: 'GET', url: '/v1/secrets', headers: { authorization: `Bearer ${key}` } });
      expect(res.statusCode).toBe(401);
    }
    const rows = ctx.storage.getAuditLog({}).filter(e => e.action === 'auth_failure');
    expect(rows.map(r => r.consumer).sort()).toEqual(['gone-job', 'old-job', 'unknown']);
    expect(rows.find(r => r.consumer === 'unknown')!.details).toMatch(/^invalid key [0-9a-f]{8}$/);
    expect(rows.find(r => r.consumer === 'old-job')!.details).toMatch(/^expired key /);
    for (const key of keys) expect(JSON.stringify(rows)).not.toContain(key);
  });

  it('a missing Authorization header is not counted toward any lockout', async () => {
    for (let i = 0; i < 10; i++) {
      expect((await ctx.app.inject({ method: 'GET', url: '/v1/secret/NONEXISTENT' })).statusCode).toBe(401);
    }
    const good = await ctx.app.inject({
      method: 'GET', url: '/v1/secret/NONEXISTENT', headers: { authorization: `Bearer ${ctx.adminKey}` },
    });
    expect(good.statusCode).not.toBe(429);
  });
});
