import type { WebhookEventPayload } from '@phonicfactory/bouncer-shared';
import type { BouncerStore, WebhookWatch } from '../store';

export const BASE_WEBHOOK_BACKOFF_MS = 30_000;
export const MAX_WEBHOOK_BACKOFF_MS = 60 * 60_000;
export const MAX_WEBHOOK_FAILURES = 10;

export function computeBackoffMs(failureCount: number): number {
  const exp = Math.max(0, failureCount - 1);
  return Math.min(MAX_WEBHOOK_BACKOFF_MS, BASE_WEBHOOK_BACKOFF_MS * 2 ** exp);
}

export interface WebhookDispatchResult {
  status: 'delivered' | 'skipped_expired' | 'skipped_backoff' | 'failed_backoff' | 'deleted_max_failures';
}

export interface WebhookDispatcherOptions {
  fetchImpl?: typeof globalThis.fetch;
  now?: () => number;
  maxFailures?: number;
}

export interface WebhookDispatcher {
  dispatch(watch: WebhookWatch, payload: WebhookEventPayload): Promise<WebhookDispatchResult>;
}

/**
 * Dispatches strictly content-free `{ spaceRef, rev }` pings to registered
 * server webhook targets with per-target exponential backoff and expiry cleanup.
 */
export function createWebhookDispatcher(store: BouncerStore, opts: WebhookDispatcherOptions = {}): WebhookDispatcher {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const now = opts.now ?? Date.now;
  const maxFailures = opts.maxFailures ?? MAX_WEBHOOK_FAILURES;

  return {
    async dispatch(watch, payload) {
      const ts = now();
      if (watch.expiresAt <= ts) {
        await store.deleteWebhookWatchByToken(watch.tokenHash);
        return { status: 'skipped_expired' };
      }
      if (watch.nextRetryAt !== null && watch.nextRetryAt > ts) {
        return { status: 'skipped_backoff' };
      }

      // Enforce content-free contract: emit strictly { spaceRef, rev }.
      const body = JSON.stringify({ spaceRef: payload.spaceRef, rev: payload.rev ?? null });
      let errMessage: string | null = null;

      try {
        const res = await fetchFn(watch.callbackUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        });
        if (res.ok) {
          if (watch.failureCount > 0 || watch.nextRetryAt !== null || watch.lastError !== null) {
            await store.recordWebhookSuccess(watch.tokenHash);
          }
          return { status: 'delivered' };
        }
        errMessage = `HTTP ${res.status}`;
      } catch (err) {
        errMessage = err instanceof Error ? err.message : 'network error';
      }

      const nextFailures = watch.failureCount + 1;
      if (nextFailures >= maxFailures) {
        await store.deleteWebhookWatchByToken(watch.tokenHash);
        return { status: 'deleted_max_failures' };
      }
      const nextRetryAt = ts + computeBackoffMs(nextFailures);
      await store.recordWebhookFailure(watch.tokenHash, nextFailures, nextRetryAt, errMessage.slice(0, 256));
      return { status: 'failed_backoff' };
    },
  };
}
