import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import type { AuthManager, AuthResult } from '../core/auth.js';
import type { AuditLogger } from '../core/audit.js';
import type { Consumer } from '../types.js';
import { createHash } from 'node:crypto';
import { isLockedOut, recordFailure, recordDistinctFailure, resetLockoutState } from '../core/lockout.js';

/** Lockout bucket for REST API bearer-token failures, keyed on IP; counts distinct failing keys. */
const API_SCOPE = 'api';
/** Lockout bucket keyed on IP plus key tag; locks one key that keeps failing. */
const API_KEY_SCOPE = 'api-key';

/** Short, non-reversible tag for a presented key, so lockout state never holds the key itself. */
function keyTag(token: string): string {
  return createHash('sha256').update(token).digest('hex').slice(0, 16);
}

// Extend Fastify request to carry the authenticated consumer
declare module 'fastify' {
  interface FastifyRequest {
    consumer?: Consumer;
  }
}

// Per-consumer rate limit tracking
interface WindowEntry {
  count: number;
  resetAt: number;
}

export const consumerWindows = new Map<string, Map<string, WindowEntry>>();

/** Reset all rate-limit and auth-failure state — for use in tests only. */
export function resetRateLimitState(): void {
  consumerWindows.clear();
  resetLockoutState();
}

/** Requests per minute, by method and matched route. Everything else gets the default. */
const RATE_LIMITS = new Map<string, number>([
  ['GET /v1/secret/:name', 60],
  ['POST /v1/secrets/batch', 20],
  ['GET /v1/env', 10],
  ['POST /v1/secret', 10],
]);
const DEFAULT_RATE_LIMIT = 60;

/** The only routes that answer without an API key. */
const KEYLESS_ROUTES = new Set(['/health']);

/**
 * Decide on the route Fastify matched, not on `request.url`. The URL is raw
 * while the router matches the decoded path, so a string check on it can
 * disagree with the router about which route is being called. A matched route
 * needs a key unless it is listed as keyless, so a new one is closed by default.
 * With no matched route there is no handler to protect, and the URL only picks
 * between a 401 and a 404.
 */
function needsKey(request: FastifyRequest): boolean {
  const route = request.routeOptions.url;
  return route === undefined ? request.url.startsWith('/v1/') : !KEYLESS_ROUTES.has(route);
}

function isRateLimited(consumerName: string, key: string, limit: number): boolean {
  const now = Date.now();
  const windowMs = 60 * 1000;

  if (!consumerWindows.has(consumerName)) {
    consumerWindows.set(consumerName, new Map());
  }
  const windows = consumerWindows.get(consumerName)!;
  const entry = windows.get(key);

  if (!entry || now >= entry.resetAt) {
    windows.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }

  entry.count++;
  if (entry.count > limit) return true;
  return false;
}

function checkAuthFailureLimit(ip: string): boolean {
  return isLockedOut(API_SCOPE, ip);
}

/**
 * Record a failed bearer auth. Every failure counts against the key's own
 * bucket. Only an `invalid` key counts toward the IP: an expired or revoked
 * key matched a real stored hash, so it is a stale job, not a guess, and a
 * batch of keys expiring together must not lock their host out.
 */
export function recordAuthFailure(ip: string, token: string, countTowardIp: boolean): void {
  const tag = keyTag(token);
  recordFailure(API_KEY_SCOPE, `${ip}|${tag}`);
  if (countTowardIp) recordDistinctFailure(API_SCOPE, ip, tag);
}

/** Put a failed key on the audit trail. The row carries a short hash tag, never the key. */
function auditAuthFailure(audit: AuditLogger, ip: string, token: string, result: AuthResult): void {
  audit.log({
    consumer: result.matchedName ?? 'unknown',
    action: 'auth_failure',
    secret_name: null,
    success: 0,
    ip_address: ip,
    details: `${result.reason} key ${keyTag(token).slice(0, 8)}`,
  });
}

export function registerAuth(app: FastifyInstance, auth: AuthManager, audit: AuditLogger): void {
  // Decorate request with consumer property
  app.decorateRequest('consumer', undefined);

  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    if (!needsKey(request)) return;

    const ip = request.ip ?? 'unknown';

    // Check if IP is locked out due to too many auth failures
    if (checkAuthFailureLimit(ip)) {
      return reply.status(429).send({ error: 'too_many_requests', message: 'Too many failed authentication attempts. Try again later.' });
    }

    const authHeader = request.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      // Missing header is not a brute-force attempt — don't count toward lockout
      return reply.status(401).send({ error: 'unauthorized', message: 'Invalid or missing API key' });
    }

    const token = authHeader.slice('Bearer '.length).trim();

    if (isLockedOut(API_KEY_SCOPE, `${ip}|${keyTag(token)}`)) {
      return reply.status(429).send({ error: 'too_many_requests', message: 'Too many failed authentication attempts with this API key. Try again later.' });
    }

    const result = auth.authenticate(token);

    if (result.reason === 'expired') {
      recordAuthFailure(ip, token, false);
      auditAuthFailure(audit, ip, token, result);
      return reply.status(401).send({ error: 'key_expired', message: `Consumer API key expired at ${result.expiresAt}` });
    }

    if (result.reason === 'revoked' || result.reason === 'invalid') {
      recordAuthFailure(ip, token, result.reason === 'invalid');
      auditAuthFailure(audit, ip, token, result);
      return reply.status(401).send({ error: 'unauthorized', message: 'Invalid or missing API key' });
    }

    // Valid — attach consumer to request
    request.consumer = result.consumer!;
  });
}

export function registerRateLimiter(app: FastifyInstance): void {
  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.consumer) return; // Keyless route, or the auth hook answered

    const consumerName = request.consumer.name;
    const route = `${request.method} ${request.routeOptions.url ?? request.url.split('?')[0]}`;
    const limit = RATE_LIMITS.get(route) ?? DEFAULT_RATE_LIMIT;
    // The decoded params keep one bucket per secret, whatever the URL's spelling.
    const key = `${route} ${JSON.stringify(request.params)}`;

    if (isRateLimited(consumerName, key, limit)) {
      return reply.status(429).send({ error: 'rate_limited', message: `Rate limit exceeded. Max ${limit} requests/minute for this endpoint.` });
    }
  });
}

export function requireAdmin(request: FastifyRequest, reply: FastifyReply): boolean {
  if (!request.consumer || request.consumer.role !== 'admin') {
    reply.status(403).send({ error: 'forbidden', message: 'Admin access required' });
    return false;
  }
  return true;
}
