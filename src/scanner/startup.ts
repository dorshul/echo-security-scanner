import type { Logger } from 'pino';

export interface WaitForTrivyOptions {
  intervalMs: number;
  timeoutMs: number;
  logger: Logger;
  signal?: AbortSignal;
  fetchFn?: typeof fetch;
}

/**
 * Polls `${serverUrl}/healthz` until it answers 200. Resolves true when healthy, false when the
 * timeout elapses or `signal` aborts. Never throws.
 */
export async function waitForTrivyServer(
  serverUrl: string,
  opts: WaitForTrivyOptions,
): Promise<boolean> {
  const fetchFn = opts.fetchFn ?? fetch;
  const url = `${serverUrl.replace(/\/+$/, '')}/healthz`;
  const deadline = Date.now() + opts.timeoutMs;
  for (;;) {
    if (opts.signal?.aborted) return false;
    try {
      const timeout = AbortSignal.timeout(5_000);
      const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;
      const res = await fetchFn(url, { signal });
      if (res.ok) return true;
      opts.logger.info({ url, status: res.status }, 'waiting for trivy server');
    } catch (err) {
      if (opts.signal?.aborted) return false;
      opts.logger.info({ url, err: (err as Error).message }, 'waiting for trivy server');
    }
    if (opts.signal?.aborted) return false;
    if (Date.now() + opts.intervalMs > deadline) return false;
    await new Promise<void>((resolve) => {
      const done = (): void => {
        clearTimeout(t);
        opts.signal?.removeEventListener('abort', done);
        resolve();
      };
      const t = setTimeout(done, opts.intervalMs);
      opts.signal?.addEventListener('abort', done, { once: true });
    });
  }
}
