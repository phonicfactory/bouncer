import { ATPROTO_METHOD, BOUNCER_METHOD } from '@phonicfactory/bouncer-shared';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from './app';
import { MemoryStore } from './store';
import { createWebhookDispatcher } from './webhook/dispatcher';

async function readJson<T = Record<string, unknown>>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

const ALICE = 'did:plc:alice1234567890abcdef1234';
const BOB = 'did:plc:bob1234567890abcdef123456';
const CAROL = 'did:plc:carol1234567890abcdef1234';
const KINSHIP_APP = 'did:web:kinship.example';
const VOXPOP_APP = 'did:web:voxpop.example';
const ROGUE_APP = 'did:web:rogue.example';
const SPACE = `at:space/${ALICE}/dev.antiphony.space.voice/3kvoice`;
const DEVICE_ID = '6f1c3a52-6b1e-4a53-9a0e-0d5c5a2f7b11';

const xrpc = (method: string, params?: Record<string, string>) =>
  `/xrpc/${method}${params ? `?${new URLSearchParams(params)}` : ''}`;

function makeApp(opts: {
  allowedCallerDids?: ReadonlySet<string>;
  namespaceWriters?: ReadonlyMap<string, string>;
  spacePolicyWriters?: ReadonlyMap<string, string>;
  fetchImpl?: typeof fetch;
  now?: () => number;
} = {}) {
  const store = new MemoryStore();
  const webhookDispatcher = createWebhookDispatcher(store, {
    fetchImpl: opts.fetchImpl ?? vi.fn(async () => new Response('ok', { status: 200 })),
    now: opts.now,
  });
  const app = createApp({
    store,
    verifyCaller: async (req) => req.headers.get('x-test-did'),
    allowedCallerDids: opts.allowedCallerDids ?? new Set([KINSHIP_APP, VOXPOP_APP]),
    namespaceWriters: opts.namespaceWriters ?? new Map([[KINSHIP_APP, 'kinship'], [VOXPOP_APP, 'voxpop']]),
    ...(opts.spacePolicyWriters ? { spacePolicyWriters: opts.spacePolicyWriters } : {}),
    webhookDispatcher,
    publicBaseUrl: 'https://bouncer.example',
    brokerDid: 'did:web:bouncer.example',
    now: opts.now,
  });
  return { app, store };
}

const jsonReq = (method: string, body: unknown, did?: string) => ({
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    ...(did ? { 'x-test-did': did } : {}),
  },
  body: JSON.stringify(body),
});

describe('Bouncer app', () => {
  it('sends the bare address to its docs page', async () => {
    const res = await makeApp().app.request('/');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('https://phonicfactory.com/parts/bouncer/');
  });

  it('serves health and neutral did.json', async () => {
    const { app } = makeApp();
    expect((await app.request('/health')).status).toBe(200);
    const didDoc = await (await app.request('/.well-known/did.json')).json();
    expect(didDoc).toEqual({
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: 'did:web:bouncer.example',
      service: [{ id: '#bouncer', type: 'BouncerBroker', serviceEndpoint: 'https://bouncer.example' }],
    });
  });

  it('fails closed on app-to-service routes when ALLOWED_CALLER_DIDS is empty', async () => {
    const { app } = makeApp({ allowedCallerDids: new Set(), namespaceWriters: new Map() });
    const res = await app.request(
      xrpc(BOUNCER_METHOD.checkListMembership),
      jsonReq('POST', { ownerDid: ALICE, memberDid: BOB, listKeys: ['kinship:support'] }, VOXPOP_APP),
    );
    expect(res.status).toBe(403);
    expect((await readJson<{ error: string }>(res)).error).toBe('CallerNotAllowed');

    const hookRes = await app.request(
      xrpc(BOUNCER_METHOD.registerWebhookWatch),
      jsonReq('POST', { callbackUrl: 'https://voxpop.example/hook', spaceRefs: [SPACE] }, VOXPOP_APP),
    );
    expect(hookRes.status).toBe(403);
  });

  it('enforces namespace write isolation on cross-owner list writes while allowing read-only cross-app lookup', async () => {
    const { app } = makeApp();

    // Kinship writes kinship:support for Alice -> 200
    const okWrite = await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { ownerDid: ALICE, listKey: 'kinship:support', memberDids: [BOB] }, KINSHIP_APP),
    );
    expect(okWrite.status).toBe(200);

    // Kinship attempts to write voxpop:vip-callers -> 403 NamespaceForbidden
    const badNs = await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { ownerDid: ALICE, listKey: 'voxpop:vip-callers', memberDids: [CAROL] }, KINSHIP_APP),
    );
    expect(badNs.status).toBe(403);
    expect((await readJson<{ error: string }>(badNs)).error).toBe('NamespaceForbidden');

    // Vox Pop writes its own namespace -> 200 (never clobbers kinship:support)
    const vpWrite = await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { ownerDid: ALICE, listKey: 'voxpop:vip-callers', memberDids: [CAROL] }, VOXPOP_APP),
    );
    expect(vpWrite.status).toBe(200);

    // Rogue app cannot write or read Alice's lists
    const rogue = await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { ownerDid: ALICE, listKey: 'rogue:list', memberDids: [BOB] }, ROGUE_APP),
    );
    expect(rogue.status).toBe(403);

    // Vox Pop read-only checks membership across kinship:support and voxpop:vip-callers
    const check = await app.request(
      xrpc(BOUNCER_METHOD.checkListMembership),
      jsonReq('POST', { ownerDid: ALICE, memberDid: BOB, listKeys: ['kinship:support', 'voxpop:vip-callers'] }, VOXPOP_APP),
    );
    expect(check.status).toBe(200);
    expect(await check.json()).toEqual({ matched: true, matchedLists: ['kinship:support'] });

    // Owner lists all lists across namespaces
    const lists = await app.request(xrpc(BOUNCER_METHOD.listDidLists), { headers: { 'x-test-did': ALICE } });
    expect(lists.status).toBe(200);
    const body = await readJson<{ items: Array<{ listKey: string }> }>(lists);
    expect(body.items.map((i) => i.listKey)).toEqual(['kinship:support', 'voxpop:vip-callers']);
  });

  it('evaluates multi-list, pair, and allowlist Space policies via checkAccess and prunes stale watches', async () => {
    const { app } = makeApp();

    // Seed kinship:support = [BOB], voxpop:vip-callers = [CAROL]
    await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { listKey: 'kinship:support', memberDids: [BOB] }, ALICE),
    );
    await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { listKey: 'voxpop:vip-callers', memberDids: [CAROL] }, ALICE),
    );

    // Alice attaches a multi-list policy referencing both namespaces
    const putPolicy = await app.request(
      xrpc(BOUNCER_METHOD.putSpacePolicy),
      jsonReq('POST', { kind: 'list', spaceRef: SPACE, listKeys: ['kinship:support', 'voxpop:vip-callers'], allowWrite: true }, ALICE),
    );
    expect(putPolicy.status).toBe(200);

    // checkAccess from Alice's PDS grants Bob and Carol, denies Eve
    const bobAccess = await app.request(xrpc(ATPROTO_METHOD.checkAccess, { space: SPACE, repo: BOB }), {
      headers: { 'x-test-did': ALICE },
    });
    expect(await bobAccess.json()).toEqual({ read: true, write: true });

    const carolAccess = await app.request(xrpc(ATPROTO_METHOD.checkAccess, { space: SPACE, repo: CAROL }), {
      headers: { 'x-test-did': ALICE },
    });
    expect(await carolAccess.json()).toEqual({ read: true, write: true });

    // Bob can watch the space; after removing Bob from kinship:support, his watch is pruned
    const watchRes = await app.request(
      xrpc(BOUNCER_METHOD.watchSpaces),
      jsonReq('POST', { deviceId: DEVICE_ID, spaceRefs: [SPACE] }, BOB),
    );
    expect(watchRes.status).toBe(200);
    const { items } = await readJson<{ items: Array<{ token: string }> }>(watchRes);
    const token = items[0]!.token;

    // Confirm registration succeeds before removal
    const confirm1 = await app.request(
      xrpc(ATPROTO_METHOD.confirmRegistration),
      jsonReq('POST', { space: SPACE, token, challenge: 'c1' }),
    );
    expect(confirm1.status).toBe(200);

    // Removing Bob from kinship:support prunes his watch
    await app.request(
      xrpc(BOUNCER_METHOD.syncList),
      jsonReq('POST', { listKey: 'kinship:support', memberDids: [] }, ALICE),
    );
    const confirm2 = await app.request(
      xrpc(ATPROTO_METHOD.confirmRegistration),
      jsonReq('POST', { space: SPACE, token, challenge: 'c2' }),
    );
    expect(confirm2.status).toBe(400);

    // Allowlist policy works as well
    await app.request(
      xrpc(BOUNCER_METHOD.putSpacePolicy),
      jsonReq('POST', { kind: 'allowlist', spaceRef: SPACE, dids: [BOB], allowWrite: false }, ALICE),
    );
    const bobAllow = await app.request(xrpc(ATPROTO_METHOD.checkAccess, { space: SPACE, repo: BOB }), {
      headers: { 'x-test-did': ALICE },
    });
    expect(await bobAllow.json()).toEqual({ read: true, write: false });
  });

  describe('policies an app sets for its own kind of space', () => {
    const TABLE_APP = 'did:web:table.example';
    const TABLE = `at:space/${ALICE}/com.table.space.campaign/one`;
    const policy = (spaceRef: string) => ({ kind: 'allowlist', spaceRef, dids: [TABLE_APP], writerDids: [BOB] });
    const put = (app: ReturnType<typeof makeApp>['app'], spaceRef: string, did: string) =>
      app.request(xrpc(BOUNCER_METHOD.putSpacePolicy), jsonReq('POST', policy(spaceRef), did));
    const access = async (app: ReturnType<typeof makeApp>['app'], repo: string) =>
      (await app.request(xrpc(ATPROTO_METHOD.checkAccess, { space: TABLE, repo }), { headers: { 'x-test-did': ALICE } })).json();
    const granted = () => makeApp({ spacePolicyWriters: new Map([[TABLE_APP, 'com.table.space']]) });

    it('lets it in somebody else\'s account, and answers their space host with it', async () => {
      const { app, store } = granted();
      expect((await put(app, TABLE, TABLE_APP)).status).toBe(200);
      expect((await store.getSpacePolicy(ALICE, TABLE))?.ownerDid).toBe(ALICE);
      expect(await access(app, BOB)).toEqual({ read: false, write: true });
      expect(await access(app, TABLE_APP)).toEqual({ read: true, write: false });
      expect(await access(app, CAROL)).toEqual({ read: false, write: false });

      const gone = await app.request(xrpc(BOUNCER_METHOD.deleteSpacePolicy), jsonReq('POST', { spaceRef: TABLE }, TABLE_APP));
      expect(await gone.json()).toEqual({ deleted: true });
      expect(await access(app, BOB)).toEqual({ read: false, write: false });
    });

    it('refuses any other kind of space, and any other app', async () => {
      const { app } = granted();
      expect((await put(app, SPACE, TABLE_APP)).status).toBe(403);
      // The prefix is whole NSID segments: this isn't under com.table.space.
      expect((await put(app, `at:space/${ALICE}/com.table.spaceship/one`, TABLE_APP)).status).toBe(403);
      expect((await put(app, TABLE, ROGUE_APP)).status).toBe(403);
      // On the app plane, but never given a kind of space.
      expect((await put(app, TABLE, KINSHIP_APP)).status).toBe(403);
      const del = await app.request(xrpc(BOUNCER_METHOD.deleteSpacePolicy), jsonReq('POST', { spaceRef: TABLE }, ROGUE_APP));
      expect(del.status).toBe(403);
    });

    it('refuses every app when none is configured', async () => {
      expect((await put(makeApp().app, TABLE, TABLE_APP)).status).toBe(403);
    });
  });

  it('registers server webhook watches and fans out content-free { spaceRef, rev } pings', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response('ok', { status: 200 }));
    const { app } = makeApp({ fetchImpl });

    const reg = await app.request(
      xrpc(BOUNCER_METHOD.registerWebhookWatch),
      jsonReq('POST', { callbackUrl: 'https://voxpop.example/hooks/bouncer', spaceRefs: [SPACE] }, VOXPOP_APP),
    );
    expect(reg.status).toBe(200);
    const { items } = await readJson<{ items: Array<{ token: string }> }>(reg);
    const token = items[0]!.token;

    const confirm = await app.request(
      xrpc(ATPROTO_METHOD.confirmRegistration),
      jsonReq('POST', { space: SPACE, token, challenge: 'xyz' }),
    );
    expect(confirm.status).toBe(200);
    expect(await confirm.json()).toEqual({ challenge: 'xyz' });

    const notify = await app.request(
      xrpc(ATPROTO_METHOD.notifySpaceUpdate),
      jsonReq('POST', {
        space: SPACE,
        token,
        update: { $type: 'com.atproto.space.notifySpaceUpdate#commit', spaceRev: '3krev99', extra: 'never-forwarded' },
      }),
    );
    expect(notify.status).toBe(200);
    expect(fetchImpl).toHaveBeenCalledWith('https://voxpop.example/hooks/bouncer', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ spaceRef: SPACE, rev: '3krev99' }),
    });

    const list = await app.request(xrpc(BOUNCER_METHOD.listWebhookWatches), {
      headers: { 'x-test-did': VOXPOP_APP },
    });
    expect((await readJson<{ items: unknown[] }>(list)).items).toHaveLength(1);

    const unreg = await app.request(
      xrpc(BOUNCER_METHOD.unregisterWebhookWatch),
      jsonReq('POST', { callbackUrl: 'https://voxpop.example/hooks/bouncer', spaceRefs: [SPACE] }, VOXPOP_APP),
    );
    expect(unreg.status).toBe(200);
    const confirmAfter = await app.request(
      xrpc(ATPROTO_METHOD.confirmRegistration),
      jsonReq('POST', { space: SPACE, token, challenge: 'xyz' }),
    );
    expect(confirmAfter.status).toBe(400);
  });
});
