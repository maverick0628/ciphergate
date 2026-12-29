import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  isLockedOut,
  recordFailure,
  recordDistinctFailure,
  clearFailures,
  resetLockoutState,
  lockoutStateSize,
  FAILURE_LIMIT,
  WINDOW_MS,
  LOCKOUT_MS,
} from '../src/core/lockout.js';

describe('per-IP failure lockout', () => {
  beforeEach(() => {
    resetLockoutState();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-07-30T12:00:00Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
    resetLockoutState();
  });

  it('is not locked out with no recorded failures', () => {
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('does not lock out at the limit, only past it', () => {
    for (let i = 0; i < FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('locks out on the failure past the limit', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
  });

  it('keeps scopes independent', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('ui', '10.0.0.1');
    expect(isLockedOut('ui', '10.0.0.1')).toBe(true);
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('keeps IPs independent', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.2')).toBe(false);
  });

  it('forgets failures once the window passes without a lockout', () => {
    for (let i = 0; i < FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    vi.advanceTimersByTime(WINDOW_MS + 1);
    // Window elapsed, so the counter restarts rather than tipping into lockout.
    recordFailure('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('stays locked out for the full lockout duration', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    vi.advanceTimersByTime(LOCKOUT_MS - 1000);
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
  });

  it('releases the lockout after it expires', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    vi.advanceTimersByTime(LOCKOUT_MS + 1000);
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('clearFailures drops the record', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
    clearFailures('api', '10.0.0.1');
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('resetLockoutState clears every scope', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api', '10.0.0.1');
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('ui', '10.0.0.9');
    resetLockoutState();
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
    expect(isLockedOut('ui', '10.0.0.9')).toBe(false);
  });

  it('counts one repeated tag once against the IP', () => {
    for (let i = 0; i < 50; i++) recordDistinctFailure('api', '10.0.0.1', 'stale-key');
    expect(isLockedOut('api', '10.0.0.1')).toBe(false);
  });

  it('locks the IP once distinct tags pass the limit', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordDistinctFailure('api', '10.0.0.1', `guess-${i}`);
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
  });

  it('counts a repeated tag again once the window passes', () => {
    recordDistinctFailure('api', '10.0.0.1', 'stale-key');
    vi.advanceTimersByTime(WINDOW_MS + 1);
    for (let i = 0; i < FAILURE_LIMIT; i++) recordDistinctFailure('api', '10.0.0.1', `guess-${i}`);
    recordDistinctFailure('api', '10.0.0.1', 'stale-key');
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
  });

  it('resetLockoutState forgets seen tags', () => {
    recordDistinctFailure('api', '10.0.0.1', 'stale-key');
    resetLockoutState();
    for (let i = 0; i < FAILURE_LIMIT; i++) recordDistinctFailure('api', '10.0.0.1', `guess-${i}`);
    recordDistinctFailure('api', '10.0.0.1', 'stale-key');
    expect(isLockedOut('api', '10.0.0.1')).toBe(true);
  });

  it('sweeps one-off failures once they expire, so guessed keys do not accumulate', () => {
    for (let i = 0; i < 100; i++) recordFailure('api-key', `10.0.0.1|guess-${i}`);
    expect(lockoutStateSize()).toBe(100);
    vi.advanceTimersByTime(WINDOW_MS + 1);
    recordFailure('api-key', '10.0.0.1|next');
    expect(lockoutStateSize()).toBe(1);
  });

  it('keeps an active lockout through a sweep', () => {
    for (let i = 0; i <= FAILURE_LIMIT; i++) recordFailure('api-key', '10.0.0.1|stale');
    vi.advanceTimersByTime(WINDOW_MS + 1);
    recordFailure('api-key', '10.0.0.1|other');
    expect(isLockedOut('api-key', '10.0.0.1|stale')).toBe(true);
  });
});
