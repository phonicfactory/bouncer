import {
  AckChangesSchema,
  ATPROTO_METHOD,
  BOUNCER_METHOD,
  BOUNCER_SERVICE_ID,
  CheckListMembershipSchema,
  CreateInviteSchema,
  CreateWatchesSchema,
  DecideRequestSchema,
  DEFAULT_WEBHOOK_TTL_S,
  DeleteListSchema,
  DeleteSpacePolicySchema,
  DeviceIdSchema,
  DidSchema,
  encodeAllowlistCursor,
  evaluateSpacePolicy,
  type Invite,
  ListAllowlistQuerySchema,
  ListDidListsQuerySchema,
  MAX_ALLOWLIST_LIMIT,
  MAX_CHANGES,
  MAX_WATCHES_PER_DEVICE,
  MAX_WEBHOOK_WATCHES_PER_CALLER,
  parseListKey,
  parseSpaceRef,
  PutSpacePolicySchema,
  RedeemInviteSchema,
  RegisterDeviceSchema,
  RegisterWebhookWatchSchema,
  RevokeSpacesSchema,
  SpaceRefSchema,
  SyncListSchema,
  UnregisterDeviceSchema,
  UnregisterWebhookWatchSchema,
  UnwatchSpacesSchema,
  type WebhookEventPayload,
} from '@phonicfactory/bouncer-shared';
import { type Context, Hono } from 'hono';
import { z } from 'zod';
import { fallbackPage } from './fallback-page';
import type { ChangePusher, IssuerNotifier } from './push/dispatcher';
import type { BouncerStore } from './store';
import { hashToken, newToken } from './tokens';
import type { WebhookDispatcher } from './webhook/dispatcher';

export { BOUNCER_SERVICE_ID };

/** Resolves the caller's DID for a request to method `lxm`, or null. */
export type CallerVerifier = (req: Request, lxm: string) => Promise<string | null>;

export interface AppDeps {
  store: BouncerStore;
  verifyCaller: CallerVerifier;
  /** Static DID allowlist for the app-to-service plane. Empty set fails closed (403). */
  allowedCallerDids: ReadonlySet<string>;
  /** Exclusive list namespace granted to each app DID for cross-owner writes. */
  namespaceWriters: ReadonlyMap<string, string>;
  /** App DID -> the space type prefix whose policies it may set in anyone's account. Unset fails closed. */
  spacePolicyWriters?: ReadonlyMap<string, string>;
  notify?: IssuerNotifier;
  pushChange?: ChangePusher;
  webhookDispatcher?: WebhookDispatcher;
  publicBaseUrl: string;
  /** Bouncer's own `did:web`. When set, `/.well-known/did.json` serves its document. */
  brokerDid?: string;
  now?: () => number;
}

const ConfirmRegistrationSchema = z.object({
  space: z.string(),
  token: z.string().max(512),
  challenge: z.string().max(512),
});

const NotifySpaceUpdateSchema = z.object({
  space: z.string(),
  token: z.string().max(512),
  update: z.object({
    $type: z.string(),
    spaceRev: z.string().max(256).optional(),
  }),
});

type Vars = { Variables: { did: string } };

const ok = <T>(c: Context, data: T, status: 200 | 201 | 202 = 200) => c.json({ success: true as const, data }, status);
const fail = (c: Context, status: 400 | 401 | 403 | 404 | 409 | 410 | 501, message: string, code?: string) =>
  c.json({ success: false as const, error: { message, ...(code ? { code } : {}) } }, status);
const xrpcFail = (c: Context, status: 400 | 401 | 403 | 404 | 409 | 410 | 501, error: string, message: string) =>
  c.json({ error, message }, status);

export function createApp(deps: AppDeps) {
  const now = deps.now ?? Date.now;
  const notify = deps.notify ?? (async () => {});
  const pushChange = deps.pushChange ?? (async () => {});
  const dispatchWebhook = deps.webhookDispatcher
    ? (watch: Parameters<WebhookDispatcher['dispatch']>[0], payload: WebhookEventPayload) =>
        deps.webhookDispatcher!.dispatch(watch, payload)
    : async () => ({ status: 'delivered' as const });

  const app = new Hono<Vars>();

  // Plane 1: Protocol-verified user / owner DID (no static allowlist).
  const requireXrpcDid = (lxm: string) => async (c: Context<Vars>, next: () => Promise<void>) => {
    const did = await deps.verifyCaller(c.req.raw, lxm);
    if (!did || !DidSchema.safeParse(did).success) return xrpcFail(c, 401, 'AuthRequired', 'authentication required');
    c.set('did', did);
    await next();
  };

  // Plane 2: App-to-service DID allowlist (fail closed when allowlist is empty or unset).
  const requireAllowedApp = (lxm: string) => async (c: Context<Vars>, next: () => Promise<void>) => {
    const did = await deps.verifyCaller(c.req.raw, lxm);
    if (!did || !DidSchema.safeParse(did).success) return xrpcFail(c, 401, 'AuthRequired', 'authentication required');
    if (deps.allowedCallerDids.size === 0 || !deps.allowedCallerDids.has(did)) {
      return xrpcFail(c, 403, 'CallerNotAllowed', 'caller DID is not authorized for this method');
    }
    c.set('did', did);
    await next();
  };

  const checkCrossOwnerListWrite = (callerDid: string, listKey: string): { ok: true } | { ok: false; status: 403; error: string; message: string } => {
    if (deps.allowedCallerDids.size === 0 || !deps.allowedCallerDids.has(callerDid)) {
      return { ok: false, status: 403, error: 'CallerNotAllowed', message: 'caller DID is not authorized for cross-owner list writes' };
    }
    const allowedNs = deps.namespaceWriters.get(callerDid);
    const parsedKey = parseListKey(listKey);
    if (!allowedNs || !parsedKey || parsedKey.namespace !== allowedNs) {
      return {
        ok: false,
        status: 403,
        error: 'NamespaceForbidden',
        message: 'caller DID may only write within its assigned list namespace',
      };
    }
    return { ok: true };
  };

  /**
   * A space's authority sets its policy. So may the app the space's type belongs
   * to: people join and leave while the authority is away. It can't touch a
   * space of any other type.
   */
  const maySetPolicy = (callerDid: string, spaceRef: string): boolean => {
    const space = parseSpaceRef(spaceRef);
    if (!space) return false;
    if (space.authority === callerDid) return true;
    const prefix = deps.spacePolicyWriters?.get(callerDid);
    return prefix !== undefined && (space.type === prefix || space.type.startsWith(`${prefix}.`));
  };

  // Someone opening the bare address in a browser gets the docs.
  app.get('/', (c) => c.redirect('https://phonicfactory.com/parts/bouncer/'));

  app.get('/health', (c) => ok(c, { ok: true }));

  app.get('/.well-known/did.json', (c) => {
    if (!deps.brokerDid) return fail(c, 404, 'no DID configured', 'NOT_FOUND');
    return c.json({
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: deps.brokerDid,
      service: [{ id: `#${BOUNCER_SERVICE_ID}`, type: 'BouncerBroker', serviceEndpoint: deps.publicBaseUrl }],
    });
  });

  // Public invite preview & sealed vCard fallback (zero-PII ciphertext only).
  app.get('/i/:token', async (c) => {
    const inv = await deps.store.getInvite(await hashToken(c.req.param('token') ?? ''));
    if (!inv) return fail(c, 404, 'invite not found', 'NOT_FOUND');
    const live = inv.expiresAt > now() && inv.uses < inv.maxUses;
    if (c.req.header('accept')?.includes('text/html')) {
      const nonce = crypto.randomUUID().replace(/-/g, '');
      c.header(
        'content-security-policy',
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'`,
      );
      c.header('referrer-policy', 'no-referrer');
      c.header('cache-control', 'no-store');
      return c.html(fallbackPage({ live, allowVcfFallback: inv.allowVcfFallback, nonce }));
    }
    return ok(c, { issuerDid: inv.issuerDid, live, allowVcfFallback: inv.allowVcfFallback });
  });

  app.post('/i/:token/vcf', async (c) => {
    const tokenHash = await hashToken(c.req.param('token') ?? '');
    const inv = await deps.store.getInvite(tokenHash);
    if (!inv || !inv.allowVcfFallback) return fail(c, 404, 'no contact card for this invite', 'NOT_FOUND');
    if (inv.expiresAt <= now() || inv.uses >= inv.maxUses) return fail(c, 410, 'invite expired or used up', 'INVITE_SPENT');
    const vcf = await deps.store.takeSealedVcf(tokenHash);
    if (!vcf) return fail(c, 410, 'contact card already collected', 'VCF_TAKEN');
    if (!(await deps.store.consumeInvite(tokenHash, now()))) return fail(c, 410, 'invite expired or used up', 'INVITE_SPENT');
    c.header('cache-control', 'no-store');
    return ok(c, vcf);
  });

  // --- Invites & explicit allowlist (user plane) ---

  app.post(`/xrpc/${BOUNCER_METHOD.createInvite}`, requireXrpcDid(BOUNCER_METHOD.createInvite), async (c) => {
    const parsed = CreateInviteSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return xrpcFail(c, 400, 'InvalidRequest', parsed.error.message);
    const { ttlSeconds, sealedVcf, ...rest } = parsed.data;
    const issuerDid = c.get('did');
    if (rest.spaceRefs.some((r) => parseSpaceRef(r)?.authority !== issuerDid)) {
      return xrpcFail(c, 403, 'NotSpaceAuthority', 'you can only invite to your own spaces');
    }
    const token = newToken();
    const tokenHash = await hashToken(token);
    const createdAt = now();
    const invite: Invite = {
      ...rest,
      issuerDid,
      uses: 0,
      createdAt,
      expiresAt: createdAt + ttlSeconds * 1000,
    };
    await deps.store.putInvite(tokenHash, invite);
    if (sealedVcf) await deps.store.putSealedVcf(tokenHash, sealedVcf);
    return c.json({ token, url: `${deps.publicBaseUrl}/i/${token}`, expiresAt: invite.expiresAt });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.redeemInvite}`, requireXrpcDid(BOUNCER_METHOD.redeemInvite), async (c) => {
    const parsed = RedeemInviteSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return xrpcFail(c, 400, 'InvalidRequest', parsed.error.message);
    const tokenHash = await hashToken(parsed.data.token);
    const requesterDid = c.get('did');
    const peek = await deps.store.getInvite(tokenHash);
    if (!peek) return xrpcFail(c, 404, 'InviteNotFound', 'invite not found');
    if (peek.issuerDid === requesterDid) return xrpcFail(c, 409, 'SelfRedeem', 'cannot redeem your own invite');
    if (peek.approvalMode === 'auto' && (await deps.store.revokedSince(peek.issuerDid, peek.spaceRefs, requesterDid, peek.createdAt))) {
      return xrpcFail(c, 410, 'InviteSpent', 'invite expired or used up');
    }
    const inv = await deps.store.consumeInvite(tokenHash, now());
    if (!inv) return xrpcFail(c, 410, 'InviteSpent', 'invite expired or used up');

    if (inv.approvalMode === 'auto') {
      await deps.store.allow(inv.issuerDid, inv.spaceRefs, requesterDid, now());
      try {
        await notify(inv.issuerDid, { kind: 'redeemed', requesterDid, bundleId: inv.bundleId });
      } catch (err) {
        console.warn(JSON.stringify({ event: 'issuer_notify_failed', kind: 'redeemed', error: String(err) }));
      }
      return c.json({ status: 'granted' as const, issuerDid: inv.issuerDid, spaceRefs: inv.spaceRefs });
    }
    const id = crypto.randomUUID();
    await deps.store.putPending({
      id,
      issuerDid: inv.issuerDid,
      requesterDid,
      bundleId: inv.bundleId,
      spaceRefs: inv.spaceRefs,
      createdAt: now(),
      status: 'pending',
    });
    try {
      await notify(inv.issuerDid, { kind: 'pending', requesterDid, bundleId: inv.bundleId });
    } catch (err) {
      console.warn(JSON.stringify({ event: 'issuer_notify_failed', kind: 'pending', error: String(err) }));
    }
    return c.json({ status: 'pending' as const, requestId: id });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listRequests}`, requireXrpcDid(BOUNCER_METHOD.listRequests), async (c) =>
    c.json({ items: await deps.store.listPending(c.get('did')), nextCursor: null }),
  );

  app.post(`/xrpc/${BOUNCER_METHOD.decideRequest}`, requireXrpcDid(BOUNCER_METHOD.decideRequest), async (c) => {
    const parsed = DecideRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return xrpcFail(c, 400, 'InvalidRequest', parsed.error.message);
    const req = await deps.store.getPending(parsed.data.id);
    if (!req || req.issuerDid !== c.get('did')) return xrpcFail(c, 404, 'RequestNotFound', 'request not found');
    if (req.status !== 'pending') return xrpcFail(c, 409, 'AlreadyDecided', `request already ${req.status}`);
    const approve = parsed.data.decision === 'approve';
    if (approve) await deps.store.allow(req.issuerDid, req.spaceRefs, req.requesterDid, now());
    await deps.store.setPendingStatus(req.id, approve ? 'approved' : 'denied');
    return c.json({ id: req.id, status: approve ? 'approved' : 'denied' });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.revoke}`, requireXrpcDid(BOUNCER_METHOD.revoke), async (c) => {
    const body = RevokeSpacesSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    if (body.data.spaceRefs.some((r) => parseSpaceRef(r)?.authority !== c.get('did'))) {
      return xrpcFail(c, 403, 'NotSpaceAuthority', 'you can only revoke your own spaces');
    }
    await deps.store.disallow(c.get('did'), body.data.spaceRefs, body.data.did, now());
    return c.json({ revoked: body.data.spaceRefs });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listAllowlist}`, requireXrpcDid(BOUNCER_METHOD.listAllowlist), async (c) => {
    const parsed = ListAllowlistQuerySchema.safeParse({
      space: c.req.query('space'),
      did: c.req.query('did'),
      limit: c.req.query('limit'),
      cursor: c.req.query('cursor'),
    });
    if (!parsed.success) return xrpcFail(c, 400, 'InvalidRequest', parsed.error.message);
    const issuerDid = c.get('did');
    const { space, did, cursor } = parsed.data;
    if (space && parseSpaceRef(space)?.authority !== issuerDid) {
      return xrpcFail(c, 403, 'NotSpaceAuthority', 'you can only inspect your own spaces');
    }
    if (cursor && parseSpaceRef(cursor.spaceRef)?.authority !== issuerDid) {
      return xrpcFail(c, 400, 'InvalidRequest', 'cursor does not belong to this issuer');
    }
    const limit = parsed.data.limit ?? MAX_ALLOWLIST_LIMIT;
    const rows = await deps.store.listAllowlist(issuerDid, { spaceRef: space, did, after: cursor, limit: limit + 1 });
    const hasMore = rows.length > limit;
    const items = hasMore ? rows.slice(0, limit) : rows;
    const last = items[items.length - 1];
    const nextCursor = hasMore && last ? encodeAllowlistCursor({ spaceRef: last.spaceRef, did: last.did }) : null;
    c.header('cache-control', 'no-store');
    return c.json({ items, nextCursor });
  });

  // --- Device watches & push tokens (user plane) ---

  app.post(`/xrpc/${BOUNCER_METHOD.watchSpaces}`, requireXrpcDid(BOUNCER_METHOD.watchSpaces), async (c) => {
    const body = CreateWatchesSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const recipientDid = c.get('did');
    const { deviceId, spaceRefs } = body.data;

    // If a space has a policy on Bouncer, verify the caller satisfies it (or is owner / explicitly allowed).
    // Spaces with no Bouncer policy defer access enforcement to the authority's PDS at authorizeSpaceSync.
    for (const r of spaceRefs) {
      const authority = parseSpaceRef(r)?.authority;
      if (!authority || authority === recipientDid) continue;
      if (await deps.store.isAllowed(authority, r, recipientDid)) continue;
      const policy = await deps.store.getSpacePolicy(authority, r);
      if (!policy) continue;
      const memberKeys = policy.kind === 'list' ? await deps.store.getMemberListKeys(authority, recipientDid, policy.listKeys) : undefined;
      if (!evaluateSpacePolicy(policy, recipientDid, memberKeys).read) {
        return xrpcFail(c, 403, 'NotAllowed', 'no access to one of these spaces');
      }
    }

    const existing = new Set(await deps.store.listWatchedSpaceRefs(recipientDid, deviceId));
    const netNew = spaceRefs.filter((r) => !existing.has(r)).length;
    if (existing.size + netNew > MAX_WATCHES_PER_DEVICE) {
      return xrpcFail(c, 400, 'WatchLimitExceeded', `watch limit of ${MAX_WATCHES_PER_DEVICE} per device exceeded`);
    }
    const items = spaceRefs.map((spaceRef) => ({ spaceRef, token: newToken() }));
    const watches = await Promise.all(
      items.map(async (i) => ({ tokenHash: await hashToken(i.token), spaceRef: i.spaceRef, recipientDid, deviceId })),
    );
    await deps.store.putWatches(watches, now());
    return c.json({ endpoint: deps.publicBaseUrl, items });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.unwatchSpaces}`, requireXrpcDid(BOUNCER_METHOD.unwatchSpaces), async (c) => {
    const body = UnwatchSpacesSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    await deps.store.deleteWatches(c.get('did'), body.data.deviceId, body.data.spaceRefs);
    return c.json({ unwatched: body.data.spaceRefs });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listChanges}`, requireXrpcDid(BOUNCER_METHOD.listChanges), async (c) => {
    const deviceId = DeviceIdSchema.safeParse(c.req.query('deviceId'));
    if (!deviceId.success) return xrpcFail(c, 400, 'InvalidRequest', deviceId.error.message);
    return c.json({ items: await deps.store.listChanges(c.get('did'), deviceId.data, MAX_CHANGES) });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.ackChanges}`, requireXrpcDid(BOUNCER_METHOD.ackChanges), async (c) => {
    const body = AckChangesSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    await deps.store.ackChanges(c.get('did'), body.data.deviceId, body.data.changes);
    return c.json({ acked: body.data.changes.length });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.registerDevice}`, requireXrpcDid(BOUNCER_METHOD.registerDevice), async (c) => {
    const body = RegisterDeviceSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    await deps.store.putDevice({
      did: c.get('did'),
      deviceId: body.data.deviceId,
      platform: body.data.platform,
      pushToken: body.data.pushToken,
      updatedAt: now(),
    });
    return c.json({ registered: true });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.unregisterDevice}`, requireXrpcDid(BOUNCER_METHOD.unregisterDevice), async (c) => {
    const body = UnregisterDeviceSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    await deps.store.deleteDevice(c.get('did'), body.data.deviceId);
    return c.json({ unregistered: true });
  });

  // --- Server webhook watches (app-to-service plane, fail closed) ---

  app.post(`/xrpc/${BOUNCER_METHOD.registerWebhookWatch}`, requireAllowedApp(BOUNCER_METHOD.registerWebhookWatch), async (c) => {
    const body = RegisterWebhookWatchSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const callerDid = c.get('did');
    const { callbackUrl, spaceRefs, ttlSeconds } = body.data;
    const existing = new Set(await deps.store.listWebhookWatchKeys(callerDid, callbackUrl));
    const netNew = spaceRefs.filter((r) => !existing.has(r)).length;
    const total = await deps.store.countWebhookWatches(callerDid);
    if (total + netNew > MAX_WEBHOOK_WATCHES_PER_CALLER) {
      return xrpcFail(c, 400, 'WatchLimitExceeded', `webhook watch limit of ${MAX_WEBHOOK_WATCHES_PER_CALLER} exceeded`);
    }
    const ts = now();
    const expiresAt = ts + (ttlSeconds ?? DEFAULT_WEBHOOK_TTL_S) * 1000;
    const items = spaceRefs.map((spaceRef) => ({ spaceRef, token: newToken() }));
    const watches = await Promise.all(
      items.map(async (i) => ({
        tokenHash: await hashToken(i.token),
        callerDid,
        callbackUrl,
        spaceRef: i.spaceRef,
        createdAt: ts,
        expiresAt,
      })),
    );
    await deps.store.putWebhookWatches(watches);
    return c.json({ endpoint: deps.publicBaseUrl, expiresAt, items });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.unregisterWebhookWatch}`, requireAllowedApp(BOUNCER_METHOD.unregisterWebhookWatch), async (c) => {
    const body = UnregisterWebhookWatchSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    await deps.store.deleteWebhookWatches(c.get('did'), body.data.callbackUrl, body.data.spaceRefs);
    return c.json({ unwatched: body.data.spaceRefs });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listWebhookWatches}`, requireAllowedApp(BOUNCER_METHOD.listWebhookWatches), async (c) => {
    c.header('cache-control', 'no-store');
    return c.json({ items: await deps.store.listWebhookWatches(c.get('did')) });
  });

  // --- Composable Space access policies (user plane, or the app the space's type belongs to) ---

  app.post(`/xrpc/${BOUNCER_METHOD.putSpacePolicy}`, requireXrpcDid(BOUNCER_METHOD.putSpacePolicy), async (c) => {
    const body = PutSpacePolicySchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const ownerDid = parseSpaceRef(body.data.spaceRef)?.authority;
    if (!ownerDid || !maySetPolicy(c.get('did'), body.data.spaceRef)) {
      return xrpcFail(c, 403, 'NotSpaceAuthority', 'you can only configure policies for your own spaces');
    }
    if (body.data.kind === 'pair' && body.data.peerDid === ownerDid) {
      return xrpcFail(c, 400, 'InvalidRequest', 'peerDid must differ from space authority');
    }
    const policy = await deps.store.putSpacePolicy(ownerDid, body.data, now());
    return c.json({ policy });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.deleteSpacePolicy}`, requireXrpcDid(BOUNCER_METHOD.deleteSpacePolicy), async (c) => {
    const body = DeleteSpacePolicySchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const ownerDid = parseSpaceRef(body.data.spaceRef)?.authority;
    if (!ownerDid || !maySetPolicy(c.get('did'), body.data.spaceRef)) {
      return xrpcFail(c, 403, 'NotSpaceAuthority', 'you can only delete policies for your own spaces');
    }
    const deleted = await deps.store.deleteSpacePolicy(ownerDid, body.data.spaceRef);
    return c.json({ deleted });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listSpacePolicies}`, requireXrpcDid(BOUNCER_METHOD.listSpacePolicies), async (c) => {
    c.header('cache-control', 'no-store');
    return c.json({ items: await deps.store.listSpacePolicies(c.get('did')) });
  });

  // --- Namespaced DID lists (namespace-isolated writes, cross-app read-only reference) ---

  app.post(`/xrpc/${BOUNCER_METHOD.syncList}`, requireXrpcDid(BOUNCER_METHOD.syncList), async (c) => {
    const body = SyncListSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const callerDid = c.get('did');
    const ownerDid = body.data.ownerDid ?? callerDid;
    if (ownerDid !== callerDid) {
      const check = checkCrossOwnerListWrite(callerDid, body.data.listKey);
      if (!check.ok) return xrpcFail(c, check.status, check.error, check.message);
    }
    await deps.store.syncList(ownerDid, body.data.listKey, body.data.memberDids, now());
    return c.json({ ownerDid, listKey: body.data.listKey, count: body.data.memberDids.length });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.deleteList}`, requireXrpcDid(BOUNCER_METHOD.deleteList), async (c) => {
    const body = DeleteListSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const callerDid = c.get('did');
    const ownerDid = body.data.ownerDid ?? callerDid;
    if (ownerDid !== callerDid) {
      const check = checkCrossOwnerListWrite(callerDid, body.data.listKey);
      if (!check.ok) return xrpcFail(c, check.status, check.error, check.message);
    }
    const deleted = await deps.store.deleteList(ownerDid, body.data.listKey);
    return c.json({ deleted });
  });

  app.get(`/xrpc/${BOUNCER_METHOD.listDidLists}`, requireXrpcDid(BOUNCER_METHOD.listDidLists), async (c) => {
    const parsed = ListDidListsQuerySchema.safeParse({
      ownerDid: c.req.query('ownerDid'),
      namespace: c.req.query('namespace'),
    });
    if (!parsed.success) return xrpcFail(c, 400, 'InvalidRequest', parsed.error.message);
    const callerDid = c.get('did');
    const ownerDid = parsed.data.ownerDid ?? callerDid;
    if (ownerDid !== callerDid && (deps.allowedCallerDids.size === 0 || !deps.allowedCallerDids.has(callerDid))) {
      return xrpcFail(c, 403, 'CallerNotAllowed', 'caller DID is not authorized to inspect another owner lists');
    }
    c.header('cache-control', 'no-store');
    return c.json({ ownerDid, items: await deps.store.listDidLists(ownerDid, parsed.data.namespace) });
  });

  app.post(`/xrpc/${BOUNCER_METHOD.checkListMembership}`, requireAllowedApp(BOUNCER_METHOD.checkListMembership), async (c) => {
    const body = CheckListMembershipSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', body.error.message);
    const memberKeys = await deps.store.getMemberListKeys(body.data.ownerDid, body.data.memberDid, body.data.listKeys);
    const matchedLists = body.data.listKeys.filter((k) => memberKeys.has(k));
    c.header('cache-control', 'no-store');
    return c.json({ matched: matchedLists.length > 0, matchedLists });
  });

  // --- ATProto PDS protocol routes ---

  app.get(`/xrpc/${ATPROTO_METHOD.checkAccess}`, async (c) => {
    const space = SpaceRefSchema.safeParse(c.req.query('space'));
    const repo = DidSchema.optional().safeParse(c.req.query('repo'));
    if (!space.success || !repo.success) return xrpcFail(c, 400, 'InvalidRequest', 'invalid space or repo');
    const authority = parseSpaceRef(space.data)?.authority;
    const caller = await deps.verifyCaller(c.req.raw, ATPROTO_METHOD.checkAccess);
    if (!authority || caller !== authority) return xrpcFail(c, 401, 'AuthRequired', 'service auth from the space authority required');
    c.header('cache-control', 'no-store');
    if (repo.data === undefined) return c.json({ read: false, write: false });
    if (await deps.store.isAllowed(authority, space.data, repo.data)) {
      return c.json({ read: true, write: false });
    }
    const policy = await deps.store.getSpacePolicy(authority, space.data);
    if (!policy) return c.json({ read: false, write: false });
    const memberKeys =
      policy.kind === 'list' ? await deps.store.getMemberListKeys(authority, repo.data, policy.listKeys) : undefined;
    return c.json(evaluateSpacePolicy(policy, repo.data, memberKeys));
  });

  app.post(`/xrpc/${ATPROTO_METHOD.confirmRegistration}`, async (c) => {
    const body = ConfirmRegistrationSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', 'invalid body');
    const tokenHash = await hashToken(body.data.token);
    const hasDeviceWatch = await deps.store.hasWatch(tokenHash, body.data.space);
    const hasWebhookWatch = hasDeviceWatch ? false : await deps.store.hasWebhookWatch(tokenHash, body.data.space, now());
    if (!hasDeviceWatch && !hasWebhookWatch) return xrpcFail(c, 400, 'InvalidRequest', 'unknown registration');
    return c.json({ challenge: body.data.challenge });
  });

  app.post(`/xrpc/${ATPROTO_METHOD.notifySpaceUpdate}`, async (c) => {
    const body = NotifySpaceUpdateSchema.safeParse(await c.req.json().catch(() => null));
    if (!body.success) return xrpcFail(c, 400, 'InvalidRequest', 'invalid body');
    const tokenHash = await hashToken(body.data.token);
    const ts = now();

    const watch = await deps.store.markChanged(tokenHash, body.data.space, ts);
    if (watch) {
      await Promise.allSettled([
        pushChange({ recipientDid: watch.recipientDid, deviceId: watch.deviceId, spaceRef: watch.spaceRef }),
      ]);
      return c.json({});
    }

    const webhook = await deps.store.getWebhookWatchByToken(tokenHash, body.data.space);
    if (!webhook) return xrpcFail(c, 400, 'InvalidRequest', 'unknown registration');
    if (webhook.expiresAt <= ts) {
      await deps.store.deleteWebhookWatchByToken(tokenHash);
      return xrpcFail(c, 400, 'InvalidRequest', 'registration expired');
    }

    // Content-free payload: strictly { spaceRef, rev }.
    const payload: WebhookEventPayload = {
      spaceRef: webhook.spaceRef,
      rev: body.data.update.spaceRev ?? null,
    };
    const results = await Promise.allSettled([dispatchWebhook(webhook, payload)]);
    if (results[0]?.status === 'rejected') {
      console.warn(JSON.stringify({ event: 'webhook_dispatch_rejected', error: String(results[0].reason) }));
    }
    return c.json({});
  });

  app.all('/xrpc/*', (c) => xrpcFail(c, 501, 'MethodNotImplemented', 'method not implemented'));

  return app;
}
