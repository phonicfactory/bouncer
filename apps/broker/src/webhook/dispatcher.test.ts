import { describe, expect, it, vi } from 'vitest';
import { MemoryStore, type WebhookWatch } from '../store';
import { hashToken } from '../tokens';
import {
  BASE_WEBHOOK_BACKOFF_MS,
  computeBackoffMs,
  createWebhookDispatcher,
  MAX_WEBHOOK_BACKOFF_MS,
} from './dispatcher';

const CALLER = 'did:web:voxpop.example';
const SPACE = 'at:space/did:plc:alice1234567890abcdef1234/dev.antiphony.space.voice/3kvoice';

async function seedWebhook(store: MemoryStore, overrides: Partial<WebhookWatch> = {}): Promise<WebhookWatch> {
  const tokenHash = overrides.tokenHash ?? (await hashToken('tok-1'));
  const createdAt = overrides.createdAt ?? 1_000_000;
  const expiresAt = overrides.expiresAt ?? createdAt + 60_000;
  await store.putWebhookWatches([
    {
      tokenHash,
      callerDid: overrides.callerDid ?? CALLER,
      callbackUrl: overrides.callbackUrl ?? 'https://voxpop.example/hook',
      spaceRef: overrides.spaceRef ?? SPACE,
      createdAt,
      expiresAt,
    },
  ]);
  return (await store.getWebhookWatchByToken(tokenHash, overrides.spaceRef ?? SPACE))!;
}

describe('WebhookDispatcher', () => {
  it('computes capped exponential backoff', () => {
    expect(computeBackoffMs(1)).toBe(BASE_WEBHOOK_BACKOFF_MS);
    expect(computeBackoffMs(2)).toBe(BASE_WEBHOOK_BACKOFF_MS * 2);
    expect(computeBackoffMs(20)).toBe(MAX_WEBHOOK_BACKOFF_MS);
  });

  it('delivers strictly content-free { spaceRef, rev } JSON', async () => {
    const store = new MemoryStore();
    const watch = await seedWebhook(store);
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response('ok', { status: 200 }));
    const dispatcher = createWebhookDispatcher(store, { fetchImpl, now: () => 1_001_000 });

    const res = await dispatcher.dispatch(watch, { spaceRef: SPACE, rev: '3krev' });
    expect(res).toEqual({ status: 'delivered' });
    expect(fetchImpl).toHaveBeenCalledWith('https://voxpop.example/hook', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ spaceRef: SPACE, rev: '3krev' }),
    });
  });

  it('applies exponential backoff on failure and resets on success', async () => {
    const store = new MemoryStore();
    let now = 1_000_000;
    const watch = await seedWebhook(store, { createdAt: now, expiresAt: now + 3_600_000 });
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response('boom', { status: 502 }));
    const dispatcher = createWebhookDispatcher(store, { fetchImpl, now: () => now, maxFailures: 3 });

    const first = await dispatcher.dispatch(watch, { spaceRef: SPACE, rev: '1' });
    expect(first).toEqual({ status: 'failed_backoff' });
    const after1 = (await store.getWebhookWatchByToken(watch.tokenHash, SPACE))!;
    expect(after1.failureCount).toBe(1);
    expect(after1.nextRetryAt).toBe(now + BASE_WEBHOOK_BACKOFF_MS);
    expect(after1.lastError).toBe('HTTP 502');

    // Still inside backoff window -> skipped without calling fetch.
    const skipped = await dispatcher.dispatch(after1, { spaceRef: SPACE, rev: '2' });
    expect(skipped).toEqual({ status: 'skipped_backoff' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    // After backoff passes and target recovers -> resets counters.
    now = after1.nextRetryAt!;
    fetchImpl.mockResolvedValueOnce(new Response('ok', { status: 200 }));
    const recovered = await dispatcher.dispatch(after1, { spaceRef: SPACE, rev: '3' });
    expect(recovered).toEqual({ status: 'delivered' });
    const afterReset = (await store.getWebhookWatchByToken(watch.tokenHash, SPACE))!;
    expect(afterReset.failureCount).toBe(0);
    expect(afterReset.nextRetryAt).toBeNull();
    expect(afterReset.lastError).toBeNull();
  });

  it('deletes webhook watch after reaching maxFailures', async () => {
    const store = new MemoryStore();
    const now = 1_000_000;
    let watch = await seedWebhook(store, { createdAt: now, expiresAt: now + 3_600_000 });
    const fetchImpl = vi.fn<typeof fetch>(async () => {
      throw new Error('ECONNRESET');
    });
    const dispatcher = createWebhookDispatcher(store, { fetchImpl, now: () => now, maxFailures: 2 });

    expect(await dispatcher.dispatch(watch, { spaceRef: SPACE, rev: null })).toEqual({ status: 'failed_backoff' });
    watch = (await store.getWebhookWatchByToken(watch.tokenHash, SPACE))!;
    watch.nextRetryAt = null;
    expect(await dispatcher.dispatch(watch, { spaceRef: SPACE, rev: null })).toEqual({ status: 'deleted_max_failures' });
    expect(await store.getWebhookWatchByToken(watch.tokenHash, SPACE)).toBeNull();
  });

  it('deletes expired webhook watch without calling fetch', async () => {
    const store = new MemoryStore();
    const watch = await seedWebhook(store, { createdAt: 1_000, expiresAt: 2_000 });
    const fetchImpl = vi.fn<typeof fetch>();
    const dispatcher = createWebhookDispatcher(store, { fetchImpl, now: () => 2_000 });

    expect(await dispatcher.dispatch(watch, { spaceRef: SPACE, rev: null })).toEqual({ status: 'skipped_expired' });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(await store.getWebhookWatchByToken(watch.tokenHash, SPACE)).toBeNull();
  });
});
