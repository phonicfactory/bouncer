import { BOUNCER_METHOD } from '@phonicfactory/bouncer-shared';
import { describe, expect, it, vi } from 'vitest';
import {
  BouncerClient,
  BouncerError,
  createDirectBouncerTransport,
  createProxyBouncerTransport,
  createServiceAuthBouncerTransport,
} from './index';

const ALICE = 'did:plc:alice1234567890abcdef1234';
const BOB = 'did:plc:bob1234567890abcdef123456';
const SPACE = `at:space/${ALICE}/dev.antiphony.space.voice/3kvoice`;

describe('BouncerClient & transports', () => {
  it('uses service-auth transport for server calls and validates responses', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      new Response(JSON.stringify({ matched: true, matchedLists: ['kinship:support'] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const getToken = vi.fn(async (lxm: string) => `jwt-for-${lxm}`);
    const client = new BouncerClient({
      transport: createServiceAuthBouncerTransport({
        baseUrl: 'https://bouncer.example/',
        getToken,
        fetchImpl,
      }),
    });

    const res = await client.checkListMembership({
      ownerDid: ALICE,
      memberDid: BOB,
      listKeys: ['kinship:support', 'voxpop:vip-callers'],
    });
    expect(res).toEqual({ matched: true, matchedLists: ['kinship:support'] });
    expect(getToken).toHaveBeenCalledWith(BOUNCER_METHOD.checkListMembership);
    expect(fetchImpl).toHaveBeenCalledWith(
      `https://bouncer.example/xrpc/${BOUNCER_METHOD.checkListMembership}`,
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          authorization: `Bearer jwt-for-${BOUNCER_METHOD.checkListMembership}`,
          'content-type': 'application/json',
        }),
      }),
    );
  });

  it('sends atproto-proxy header via proxy transport', async () => {
    const fetchHandler = vi.fn(async () =>
      new Response(JSON.stringify({ ownerDid: ALICE, items: [] }), { status: 200 }),
    );
    const client = new BouncerClient({
      transport: createProxyBouncerTransport({ fetchHandler }, 'did:web:bouncer.example#bouncer'),
    });

    await client.listDidLists({ namespace: 'kinship' });
    expect(fetchHandler).toHaveBeenCalledWith(
      `/xrpc/${BOUNCER_METHOD.listDidLists}?namespace=kinship`,
      expect.objectContaining({
        method: 'GET',
        headers: { 'atproto-proxy': 'did:web:bouncer.example#bouncer' },
      }),
    );
  });

  it('routes invite calls over directTransport and throws BouncerError on failures', async () => {
    const fetchHandler = vi.fn(async () =>
      new Response(JSON.stringify({ token: 'svc-tok' }), { status: 200 }),
    );
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      new Response(JSON.stringify({ error: 'InviteSpent', message: 'invite expired or used up' }), { status: 410 }),
    );
    const client = new BouncerClient({
      transport: createProxyBouncerTransport({ fetchHandler }, 'did:web:bouncer.example#bouncer'),
      directTransport: createDirectBouncerTransport(
        { fetchHandler },
        'https://bouncer.example',
        'did:web:bouncer.example#bouncer',
        fetchImpl,
      ),
    });

    await expect(client.redeemInvite({ token: 'abc' })).rejects.toMatchObject({
      name: 'BouncerError',
      status: 410,
      code: 'InviteSpent',
    });
    expect(fetchHandler).toHaveBeenCalledWith(
      `/xrpc/com.atproto.server.getServiceAuth?aud=did%3Aweb%3Abouncer.example%23bouncer&lxm=${encodeURIComponent(BOUNCER_METHOD.redeemInvite)}`,
      { method: 'GET' },
    );
    expect(new BouncerError(403, 'Forbidden', 'nope').status).toBe(403);
  });

  it('supports webhook watch registration', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      new Response(
        JSON.stringify({
          endpoint: 'https://bouncer.example',
          expiresAt: 1700000000000,
          items: [{ spaceRef: SPACE, token: 'notify-tok' }],
        }),
        { status: 200 },
      ),
    );
    const client = new BouncerClient({
      transport: createServiceAuthBouncerTransport({
        baseUrl: 'https://bouncer.example',
        getToken: async () => 'tok',
        fetchImpl,
      }),
    });
    const out = await client.registerWebhookWatch({
      callbackUrl: 'https://voxpop.example/hooks/bouncer',
      spaceRefs: [SPACE],
    });
    expect(out.items).toEqual([{ spaceRef: SPACE, token: 'notify-tok' }]);
  });
});
