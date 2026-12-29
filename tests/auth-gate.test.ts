import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { connect, type AddressInfo } from 'node:net';
import Fastify, { type HTTPMethods, type RouteOptions } from 'fastify';
import { createTestEnv } from './helpers.js';
import { SqliteStorage } from '../src/storage/sqlite.js';
import { SecretCache } from '../src/core/cache.js';
import { AuthManager } from '../src/core/auth.js';
import { AuditLogger } from '../src/core/audit.js';
import { SecretsService } from '../src/core/secrets-service.js';
import { deriveKey } from '../src/storage/crypto.js';
import { registerAuth, registerRateLimiter, resetRateLimitState } from '../src/api/middleware.js';
import { registerRoutes } from '../src/api/routes.js';
import { loadConfig } from '../src/config.js';

/** The API as server.ts builds it, plus a list of every route it registers. */
async function createGatedApp() {
  const env = createTestEnv();
  const storage = new SqliteStorage(env.dbPath);
  const salt = randomBytes(16);
  storage.setSalt(salt);
  const key = await deriveKey(readFileSync(env.keyfilePath), salt);
  const auth = new AuthManager(storage);
  const audit = new AuditLogger(storage, { enabled: false, appToken: '', userKey: '' });
  const service = new SecretsService(storage, key, new SecretCache(300), audit);

  const app = Fastify({ logger: false });
  const routes: Array<{ method: HTTPMethods; url: string }> = [];
  app.addHook('onRoute', (route: RouteOptions) => {
    for (const method of [route.method].flat()) routes.push({ method, url: route.url });
  });
  registerAuth(app, auth, audit);
  registerRateLimiter(app);
  registerRoutes(app, service, auth, loadConfig(), Date.now());
  // Stands in for a route someone adds later and forgets to think about.
  app.get('/added-later', async () => ({ reached: true }));

  service.createSecret({ name: 'GATED', value: 'gated-value', consumers: ['reader'], tags: [] }, 'admin', 'test');
  service.createSecret({ name: 'OTHER', value: 'other-value', consumers: ['reader'], tags: [] }, 'admin', 'test');
  const { apiKey } = auth.createConsumer('reader', 'reader');
  return { app, storage, env, routes, apiKey };
}

/** The same path with its first character percent-encoded. The router decodes it. */
function encoded(path: string): string {
  return `/%${path.charCodeAt(1).toString(16)}${path.slice(2)}`;
}

describe('API auth gate', () => {
  let ctx: Awaited<ReturnType<typeof createGatedApp>>;

  beforeEach(async () => {
    resetRateLimitState();
    ctx = await createGatedApp();
  });

  afterEach(async () => {
    await ctx.app.close();
    ctx.storage.close();
    ctx.env.cleanup();
  });

  const get = (url: string, apiKey?: string) =>
    ctx.app.inject({ method: 'GET', url, headers: apiKey ? { authorization: `Bearer ${apiKey}` } : {} });

  it('every registered route except /health needs a key, however its path is spelled', async () => {
    expect(encoded('/v1/secrets')).toBe('/%761/secrets');
    const gated = ctx.routes.filter((r) => r.url !== '/health');
    expect(gated.length).toBeGreaterThan(12);
    for (const { method, url } of gated) {
      const path = url.replace(':name', 'GATED');
      for (const spelling of [path, encoded(path)]) {
        const res = await ctx.app.inject({ method, url: spelling });
        expect(`${method} ${spelling} ${res.statusCode}`).toBe(`${method} ${spelling} 401`);
      }
    }
  });

  it('needs a key when the request line carries an absolute URL', async () => {
    await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    const { port } = ctx.app.server.address() as AddressInfo;
    const response = await new Promise<string>((resolve, reject) => {
      const socket = connect(port, '127.0.0.1', () => {
        socket.write('GET http://gateway/v1/secret/GATED/history HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n');
      });
      let data = '';
      socket.on('data', (chunk) => { data += chunk; });
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });
    expect(response).toMatch(/^HTTP\/1\.1 401 /);
  });

  it('leaves /health open in either spelling', async () => {
    expect((await get('/health')).statusCode).toBe(200);
    expect((await get(encoded('/health'))).statusCode).toBe(200);
  });

  it.each(['/v1/secret/GATED', '/v1/secrets', '/v1/env', '/v1/secret/GATED/history', '/added-later'])(
    'serves %s the same in either spelling with a valid key',
    async (path) => {
      const plain = await get(path, ctx.apiKey);
      const other = await get(encoded(path), ctx.apiKey);
      expect(plain.statusCode).toBe(200);
      expect(other.statusCode).toBe(200);
      expect(other.body).toBe(plain.body);
    },
  );

  it('answers an unmatched path as before: 401 under /v1/, otherwise 404', async () => {
    expect((await get('/v1/nope')).statusCode).toBe(401);
    expect((await get('/v1/nope', ctx.apiKey)).statusCode).toBe(404);
    expect((await get('/nope')).statusCode).toBe(404);
  });

  it('counts every spelling of a path against one rate limit, per secret', async () => {
    const spellings = ['/v1/secret/GATED', '/%761/secret/GATED', '/v1/secret/%47ATED', '/v1/secret/GATED?x=1'];
    for (let i = 0; i < 60; i++) {
      expect((await get(spellings[i % spellings.length], ctx.apiKey)).statusCode).toBe(200);
    }
    for (const url of spellings) expect((await get(url, ctx.apiKey)).statusCode).toBe(429);
    expect((await get('/v1/secret/OTHER', ctx.apiKey)).statusCode).toBe(200);
  });

  it.each([
    ['GET', '/v1/env', 10],
    ['POST', '/v1/secret', 10],
    ['POST', '/v1/secrets/batch', 20],
    ['GET', '/v1/secrets', 60],
    ['GET', '/v1/secret/GATED/history', 60],
    ['GET', '/v1/nope', 60],
  ] as const)('%s %s allows %i requests a minute', async (method, path, limit) => {
    const send = (url: string) =>
      ctx.app.inject({ method, url, headers: { authorization: `Bearer ${ctx.apiKey}` }, payload: method === 'POST' ? {} : undefined });
    for (let i = 0; i < limit; i++) expect((await send(path)).statusCode).not.toBe(429);
    expect((await send(path)).statusCode).toBe(429);
  });
});
