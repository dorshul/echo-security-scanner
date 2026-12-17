import { describe, expect, it } from 'vitest';
import pino from 'pino';
import { waitForTrivyServer } from '../../src/scanner/startup.js';

const logger = pino({ level: 'silent' });

describe('waitForTrivyServer', () => {
  it('returns true once healthz answers 200, after N failed tries', async () => {
    let calls = 0;
    const fetchFn = (async () => {
      calls++;
      if (calls < 3) throw new Error('connection refused');
      return new Response('ok', { status: 200 });
    }) as typeof fetch;
    const ok = await waitForTrivyServer('http://trivy:4954/', {
      intervalMs: 5,
      timeoutMs: 5_000,
      logger,
      fetchFn,
    });
    expect(ok).toBe(true);
    expect(calls).toBe(3);
  });

  it('treats a non-2xx response as not ready', async () => {
    let calls = 0;
    const urls: string[] = [];
    const fetchFn = (async (u: string) => {
      urls.push(u);
      return new Response('', { status: ++calls < 2 ? 503 : 200 });
    }) as unknown as typeof fetch;
    expect(
      await waitForTrivyServer('http://trivy:4954/', {
        intervalMs: 5,
        timeoutMs: 5_000,
        logger,
        fetchFn,
      }),
    ).toBe(true);
    expect(urls[0]).toBe('http://trivy:4954/healthz');
  });

  it('gives up after the timeout', async () => {
    const fetchFn = (async () => new Response('', { status: 503 })) as typeof fetch;
    expect(
      await waitForTrivyServer('http://t', { intervalMs: 20, timeoutMs: 60, logger, fetchFn }),
    ).toBe(false);
  });

  it('returns false promptly when aborted during the wait between tries', async () => {
    const fetchFn = (async () => new Response('', { status: 503 })) as typeof fetch;
    const ac = new AbortController();
    const started = Date.now();
    const p = waitForTrivyServer('http://t', {
      intervalMs: 60_000,
      timeoutMs: 600_000,
      logger,
      signal: ac.signal,
      fetchFn,
    });
    setTimeout(() => ac.abort(), 30);
    expect(await p).toBe(false);
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('aborts a hanging fetch promptly', async () => {
    const fetchFn = ((_u: string, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      })) as unknown as typeof fetch;
    const ac = new AbortController();
    const started = Date.now();
    const p = waitForTrivyServer('http://t', {
      intervalMs: 60_000,
      timeoutMs: 600_000,
      logger,
      signal: ac.signal,
      fetchFn,
    });
    setTimeout(() => ac.abort(), 30);
    expect(await p).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('returns false immediately when already aborted', async () => {
    let calls = 0;
    const fetchFn = (async () => {
      calls++;
      return new Response('ok');
    }) as typeof fetch;
    expect(
      await waitForTrivyServer('http://t', {
        intervalMs: 5,
        timeoutMs: 1_000,
        logger,
        signal: AbortSignal.abort(),
        fetchFn,
      }),
    ).toBe(false);
    expect(calls).toBe(0);
  });
});
