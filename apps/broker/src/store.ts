import {
  type AllowlistCursor,
  type AllowlistEntry,
  type DidListSummary,
  evaluateSpacePolicy,
  type Invite,
  type PushDevice,
  type SealedVcf,
  type SpaceChange,
  type SpacePolicy,
  type StoredSpacePolicy,
  type WebhookWatchSummary,
} from '@phonicfactory/bouncer-shared';

export interface PendingRequest {
  id: string;
  issuerDid: string;
  requesterDid: string;
  bundleId: string;
  spaceRefs: string[];
  createdAt: number;
  status: 'pending' | 'approved' | 'denied';
}

export interface Watch {
  tokenHash: string;
  spaceRef: string;
  recipientDid: string;
  deviceId: string;
}

export interface WebhookWatch {
  tokenHash: string;
  callerDid: string;
  callbackUrl: string;
  spaceRef: string;
  createdAt: number;
  expiresAt: number;
  failureCount: number;
  nextRetryAt: number | null;
  lastError: string | null;
}

export interface AllowlistQuery {
  spaceRef?: string;
  did?: string;
  after?: AllowlistCursor;
  limit: number;
}

const codeUnitCmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Persistence port for Bouncer.
 * Strictly zero-PII and content-free.
 */
export interface BouncerStore {
  // Invites & sealed vCards
  putInvite(tokenHash: string, invite: Invite): Promise<void>;
  getInvite(tokenHash: string): Promise<Invite | null>;
  consumeInvite(tokenHash: string, now: number): Promise<Invite | null>;
  putSealedVcf(tokenHash: string, vcf: SealedVcf): Promise<void>;
  takeSealedVcf(tokenHash: string): Promise<SealedVcf | null>;

  // Explicit allowlist & revocations
  allow(issuerDid: string, spaceRefs: string[], allowedDid: string, now: number): Promise<void>;
  disallow(issuerDid: string, spaceRefs: string[], allowedDid: string, now: number): Promise<void>;
  revokedSince(issuerDid: string, spaceRefs: string[], did: string, since: number): Promise<boolean>;
  isAllowed(issuerDid: string, spaceRef: string, did: string): Promise<boolean>;
  listAllowlist(issuerDid: string, query: AllowlistQuery): Promise<AllowlistEntry[]>;

  // Pending manual-approval requests
  putPending(req: PendingRequest): Promise<void>;
  getPending(id: string): Promise<PendingRequest | null>;
  listPending(issuerDid: string): Promise<PendingRequest[]>;
  setPendingStatus(id: string, status: 'approved' | 'denied'): Promise<void>;

  // Device space watches & changes
  putWatches(watches: Watch[], now: number): Promise<void>;
  hasWatch(tokenHash: string, spaceRef: string): Promise<boolean>;
  countWatches(recipientDid: string, deviceId: string): Promise<number>;
  listWatchedSpaceRefs(recipientDid: string, deviceId: string): Promise<string[]>;
  deleteWatches(recipientDid: string, deviceId: string, spaceRefs: readonly string[]): Promise<void>;
  markChanged(tokenHash: string, spaceRef: string, now: number): Promise<Watch | null>;
  listChanges(recipientDid: string, deviceId: string, limit: number): Promise<SpaceChange[]>;
  ackChanges(recipientDid: string, deviceId: string, changes: SpaceChange[]): Promise<void>;

  // Push device tokens
  putDevice(device: PushDevice): Promise<void>;
  deleteDevice(did: string, deviceId: string): Promise<void>;
  deleteDevicesByToken(pushTokens: readonly string[]): Promise<void>;
  getDevice(did: string, deviceId: string): Promise<PushDevice | null>;
  listDevices(did: string): Promise<PushDevice[]>;

  // Composable Space access policies (`pair` | `list` | `allowlist`)
  putSpacePolicy(ownerDid: string, policy: SpacePolicy, now: number): Promise<StoredSpacePolicy>;
  getSpacePolicy(ownerDid: string, spaceRef: string): Promise<StoredSpacePolicy | null>;
  deleteSpacePolicy(ownerDid: string, spaceRef: string): Promise<boolean>;
  listSpacePolicies(ownerDid: string): Promise<StoredSpacePolicy[]>;

  // Namespaced DID lists (`did_lists`)
  syncList(ownerDid: string, listKey: string, memberDids: readonly string[], now: number): Promise<void>;
  deleteList(ownerDid: string, listKey: string): Promise<boolean>;
  listDidLists(ownerDid: string, namespace?: string): Promise<DidListSummary[]>;
  getMemberListKeys(ownerDid: string, memberDid: string, listKeys?: readonly string[]): Promise<Set<string>>;

  // Server webhook watches (app-to-service plane)
  putWebhookWatches(watches: Pick<WebhookWatch, 'tokenHash' | 'callerDid' | 'callbackUrl' | 'spaceRef' | 'createdAt' | 'expiresAt'>[]): Promise<void>;
  hasWebhookWatch(tokenHash: string, spaceRef: string, now: number): Promise<boolean>;
  getWebhookWatchByToken(tokenHash: string, spaceRef: string): Promise<WebhookWatch | null>;
  listWebhookWatchKeys(callerDid: string, callbackUrl: string): Promise<string[]>;
  countWebhookWatches(callerDid: string): Promise<number>;
  deleteWebhookWatches(callerDid: string, callbackUrl: string, spaceRefs: readonly string[]): Promise<void>;
  deleteWebhookWatchByToken(tokenHash: string): Promise<void>;
  listWebhookWatches(callerDid: string): Promise<WebhookWatchSummary[]>;
  recordWebhookSuccess(tokenHash: string): Promise<void>;
  recordWebhookFailure(tokenHash: string, failureCount: number, nextRetryAt: number, lastError: string): Promise<void>;
  sweepExpiredWebhooks(now: number): Promise<void>;
}

function toWebhookSummary(w: WebhookWatch): WebhookWatchSummary {
  return {
    callerDid: w.callerDid,
    callbackUrl: w.callbackUrl,
    spaceRef: w.spaceRef,
    expiresAt: w.expiresAt,
    failureCount: w.failureCount,
    nextRetryAt: w.nextRetryAt,
    lastError: w.lastError,
  };
}

export class MemoryStore implements BouncerStore {
  private invites = new Map<string, Invite>();
  private allowed = new Map<string, { issuerDid: string; spaceRef: string; did: string; grantedAt: number }>();
  private revoked = new Map<string, number>();
  private pending = new Map<string, PendingRequest>();
  private vcfs = new Map<string, SealedVcf>();
  private watches: (Watch & { changedAt: number | null })[] = [];
  private devices = new Map<string, PushDevice>();
  private policies = new Map<string, StoredSpacePolicy>();
  /** Map<ownerDid, Map<listKey, { members: Set<string>; updatedAt: number }>> */
  private didLists = new Map<string, Map<string, { members: Set<string>; updatedAt: number }>>();
  private webhooks = new Map<string, WebhookWatch>();

  private key = (i: string, s: string, d: string) => `${i}\u0000${s}\u0000${d}`;
  private deviceKey = (did: string, deviceId: string) => `${did}\u0000${deviceId}`;
  private policyKey = (ownerDid: string, spaceRef: string) => `${ownerDid}\u0000${spaceRef}`;

  private async pruneStaleListWatches(ownerDid: string, listKey: string): Promise<void> {
    const affectedSpaces = new Map<string, StoredSpacePolicy>();
    for (const p of this.policies.values()) {
      if (p.ownerDid === ownerDid && p.kind === 'list' && p.listKeys.includes(listKey)) {
        affectedSpaces.set(p.spaceRef, p);
      }
    }
    if (affectedSpaces.size === 0) return;

    const ownerLists = this.didLists.get(ownerDid);
    this.watches = this.watches.filter((w) => {
      if (w.recipientDid === ownerDid) return true;
      const policy = affectedSpaces.get(w.spaceRef);
      if (!policy || policy.kind !== 'list') return true;
      if (this.allowed.has(this.key(ownerDid, w.spaceRef, w.recipientDid))) return true;
      const memberKeys = new Set<string>();
      for (const k of policy.listKeys) {
        if (ownerLists?.get(k)?.members.has(w.recipientDid)) memberKeys.add(k);
      }
      return evaluateSpacePolicy(policy, w.recipientDid, memberKeys).read;
    });
  }

  async putInvite(h: string, inv: Invite) { this.invites.set(h, { ...inv }); }
  async getInvite(h: string) { return this.invites.get(h) ?? null; }
  async consumeInvite(h: string, now: number) {
    const inv = this.invites.get(h);
    if (!inv || inv.expiresAt <= now || inv.uses >= inv.maxUses) return null;
    inv.uses++;
    return { ...inv };
  }
  async putSealedVcf(h: string, v: SealedVcf) { this.vcfs.set(h, { ...v }); }
  async takeSealedVcf(h: string) {
    const v = this.vcfs.get(h) ?? null;
    this.vcfs.delete(h);
    return v;
  }

  async allow(i: string, refs: string[], d: string, now: number) {
    for (const r of refs) {
      const k = this.key(i, r, d);
      if (!this.allowed.has(k)) this.allowed.set(k, { issuerDid: i, spaceRef: r, did: d, grantedAt: now });
    }
  }
  async disallow(i: string, refs: string[], d: string, now: number) {
    for (const r of refs) {
      this.allowed.delete(this.key(i, r, d));
      this.revoked.set(this.key(i, r, d), now);
    }
    this.watches = this.watches.filter((w) => !(w.recipientDid === d && refs.includes(w.spaceRef)));
  }
  async revokedSince(i: string, refs: string[], d: string, since: number) {
    return refs.some((r) => (this.revoked.get(this.key(i, r, d)) ?? -1) >= since);
  }
  async isAllowed(i: string, r: string, d: string) { return this.allowed.has(this.key(i, r, d)); }
  async listAllowlist(issuerDid: string, query: AllowlistQuery): Promise<AllowlistEntry[]> {
    if (query.limit <= 0) return [];
    const { spaceRef, did, after } = query;
    return [...this.allowed.values()]
      .filter((e) => {
        if (e.issuerDid !== issuerDid) return false;
        if (spaceRef !== undefined && e.spaceRef !== spaceRef) return false;
        if (did !== undefined && e.did !== did) return false;
        if (after) {
          const spaceCmp = codeUnitCmp(e.spaceRef, after.spaceRef);
          if (spaceCmp < 0 || (spaceCmp === 0 && codeUnitCmp(e.did, after.did) <= 0)) return false;
        }
        return true;
      })
      .sort((a, b) => codeUnitCmp(a.spaceRef, b.spaceRef) || codeUnitCmp(a.did, b.did))
      .slice(0, query.limit)
      .map((e) => ({ spaceRef: e.spaceRef, did: e.did, grantedAt: e.grantedAt }));
  }

  async putPending(req: PendingRequest) { this.pending.set(req.id, { ...req }); }
  async getPending(id: string) { return this.pending.get(id) ?? null; }
  async listPending(i: string) { return [...this.pending.values()].filter((p) => p.issuerDid === i && p.status === 'pending'); }
  async setPendingStatus(id: string, status: 'approved' | 'denied') {
    const p = this.pending.get(id);
    if (p) p.status = status;
  }

  async putWatches(watches: Watch[]) {
    for (const w of watches) {
      const old = this.watches.find((o) => o.recipientDid === w.recipientDid && o.deviceId === w.deviceId && o.spaceRef === w.spaceRef);
      if (old) old.tokenHash = w.tokenHash;
      else this.watches.push({ ...w, changedAt: null });
    }
  }
  async hasWatch(h: string, r: string) { return this.watches.some((w) => w.tokenHash === h && w.spaceRef === r); }
  async countWatches(d: string, deviceId: string) {
    return this.watches.filter((w) => w.recipientDid === d && w.deviceId === deviceId).length;
  }
  async listWatchedSpaceRefs(d: string, deviceId: string) {
    return this.watches.filter((w) => w.recipientDid === d && w.deviceId === deviceId).map((w) => w.spaceRef);
  }
  async deleteWatches(d: string, deviceId: string, spaceRefs: readonly string[]) {
    const doomed = new Set(spaceRefs);
    this.watches = this.watches.filter((w) => !(w.recipientDid === d && w.deviceId === deviceId && doomed.has(w.spaceRef)));
  }
  async markChanged(h: string, r: string, now: number) {
    const w = this.watches.find((o) => o.tokenHash === h && o.spaceRef === r);
    if (!w) return null;
    w.changedAt = Math.max(now, (w.changedAt ?? 0) + 1);
    const { changedAt: _, ...watch } = w;
    return watch;
  }
  async listChanges(d: string, deviceId: string, limit: number) {
    return this.watches
      .flatMap((w) => (w.recipientDid === d && w.deviceId === deviceId && w.changedAt !== null ? [{ spaceRef: w.spaceRef, changedAt: w.changedAt }] : []))
      .sort((a, b) => a.changedAt - b.changedAt)
      .slice(0, limit);
  }
  async ackChanges(d: string, deviceId: string, changes: SpaceChange[]) {
    for (const c of changes) {
      const w = this.watches.find((o) => o.recipientDid === d && o.deviceId === deviceId && o.spaceRef === c.spaceRef);
      if (w?.changedAt != null && w.changedAt <= c.changedAt) w.changedAt = null;
    }
  }

  async putDevice(device: PushDevice) {
    for (const [k, existing] of this.devices) {
      if (existing.pushToken === device.pushToken && !(existing.did === device.did && existing.deviceId === device.deviceId)) {
        this.devices.delete(k);
      }
    }
    this.devices.set(this.deviceKey(device.did, device.deviceId), { ...device });
  }
  async deleteDevice(did: string, deviceId: string) { this.devices.delete(this.deviceKey(did, deviceId)); }
  async deleteDevicesByToken(pushTokens: readonly string[]) {
    if (pushTokens.length === 0) return;
    const doomed = new Set(pushTokens);
    for (const [k, existing] of this.devices) {
      if (doomed.has(existing.pushToken)) this.devices.delete(k);
    }
  }
  async getDevice(did: string, deviceId: string) {
    const found = this.devices.get(this.deviceKey(did, deviceId));
    return found ? { ...found } : null;
  }
  async listDevices(did: string) {
    return [...this.devices.values()]
      .filter((d) => d.did === did)
      .sort((a, b) => codeUnitCmp(a.deviceId, b.deviceId))
      .map((d) => ({ ...d }));
  }

  async putSpacePolicy(ownerDid: string, policy: SpacePolicy, now: number): Promise<StoredSpacePolicy> {
    const stored: StoredSpacePolicy = { ...policy, ownerDid, updatedAt: now };
    this.policies.set(this.policyKey(ownerDid, policy.spaceRef), stored);
    return { ...stored };
  }
  async getSpacePolicy(ownerDid: string, spaceRef: string): Promise<StoredSpacePolicy | null> {
    const found = this.policies.get(this.policyKey(ownerDid, spaceRef));
    return found ? { ...found } : null;
  }
  async deleteSpacePolicy(ownerDid: string, spaceRef: string): Promise<boolean> {
    const existed = this.policies.delete(this.policyKey(ownerDid, spaceRef));
    if (existed) {
      this.watches = this.watches.filter((w) => !(w.spaceRef === spaceRef && w.recipientDid !== ownerDid));
    }
    return existed;
  }
  async listSpacePolicies(ownerDid: string): Promise<StoredSpacePolicy[]> {
    return [...this.policies.values()]
      .filter((p) => p.ownerDid === ownerDid)
      .sort((a, b) => codeUnitCmp(a.spaceRef, b.spaceRef))
      .map((p) => ({ ...p }));
  }

  async syncList(ownerDid: string, listKey: string, memberDids: readonly string[], now: number): Promise<void> {
    let ownerLists = this.didLists.get(ownerDid);
    if (!ownerLists) {
      ownerLists = new Map();
      this.didLists.set(ownerDid, ownerLists);
    }
    if (memberDids.length === 0) {
      ownerLists.delete(listKey);
    } else {
      ownerLists.set(listKey, { members: new Set(memberDids), updatedAt: now });
    }
    await this.pruneStaleListWatches(ownerDid, listKey);
  }
  async deleteList(ownerDid: string, listKey: string): Promise<boolean> {
    const existed = this.didLists.get(ownerDid)?.delete(listKey) ?? false;
    if (existed) await this.pruneStaleListWatches(ownerDid, listKey);
    return existed;
  }
  async listDidLists(ownerDid: string, namespace?: string): Promise<DidListSummary[]> {
    const ownerLists = this.didLists.get(ownerDid);
    if (!ownerLists) return [];
    const prefix = namespace ? `${namespace}:` : undefined;
    return [...ownerLists.entries()]
      .filter(([key]) => (prefix ? key.startsWith(prefix) : true))
      .sort(([a], [b]) => codeUnitCmp(a, b))
      .map(([listKey, data]) => ({ listKey, memberCount: data.members.size, updatedAt: data.updatedAt }));
  }
  async getMemberListKeys(ownerDid: string, memberDid: string, listKeys?: readonly string[]): Promise<Set<string>> {
    const ownerLists = this.didLists.get(ownerDid);
    const out = new Set<string>();
    if (!ownerLists) return out;
    if (listKeys) {
      for (const k of listKeys) {
        if (ownerLists.get(k)?.members.has(memberDid)) out.add(k);
      }
      return out;
    }
    for (const [k, data] of ownerLists) {
      if (data.members.has(memberDid)) out.add(k);
    }
    return out;
  }

  async putWebhookWatches(
    watches: Pick<WebhookWatch, 'tokenHash' | 'callerDid' | 'callbackUrl' | 'spaceRef' | 'createdAt' | 'expiresAt'>[],
  ): Promise<void> {
    for (const w of watches) {
      for (const [hash, existing] of this.webhooks) {
        if (existing.callerDid === w.callerDid && existing.callbackUrl === w.callbackUrl && existing.spaceRef === w.spaceRef) {
          this.webhooks.delete(hash);
        }
      }
      this.webhooks.set(w.tokenHash, {
        ...w,
        failureCount: 0,
        nextRetryAt: null,
        lastError: null,
      });
    }
  }
  async hasWebhookWatch(tokenHash: string, spaceRef: string, now: number): Promise<boolean> {
    const w = this.webhooks.get(tokenHash);
    return w !== undefined && w.spaceRef === spaceRef && w.expiresAt > now;
  }
  async getWebhookWatchByToken(tokenHash: string, spaceRef: string): Promise<WebhookWatch | null> {
    const w = this.webhooks.get(tokenHash);
    if (!w || w.spaceRef !== spaceRef) return null;
    return { ...w };
  }
  async listWebhookWatchKeys(callerDid: string, callbackUrl: string): Promise<string[]> {
    return [...this.webhooks.values()]
      .filter((w) => w.callerDid === callerDid && w.callbackUrl === callbackUrl)
      .map((w) => w.spaceRef);
  }
  async countWebhookWatches(callerDid: string): Promise<number> {
    return [...this.webhooks.values()].filter((w) => w.callerDid === callerDid).length;
  }
  async deleteWebhookWatches(callerDid: string, callbackUrl: string, spaceRefs: readonly string[]): Promise<void> {
    const doomed = new Set(spaceRefs);
    for (const [hash, w] of this.webhooks) {
      if (w.callerDid === callerDid && w.callbackUrl === callbackUrl && doomed.has(w.spaceRef)) {
        this.webhooks.delete(hash);
      }
    }
  }
  async deleteWebhookWatchByToken(tokenHash: string): Promise<void> {
    this.webhooks.delete(tokenHash);
  }
  async listWebhookWatches(callerDid: string): Promise<WebhookWatchSummary[]> {
    return [...this.webhooks.values()]
      .filter((w) => w.callerDid === callerDid)
      .sort((a, b) => codeUnitCmp(a.spaceRef, b.spaceRef) || codeUnitCmp(a.callbackUrl, b.callbackUrl))
      .map(toWebhookSummary);
  }
  async recordWebhookSuccess(tokenHash: string): Promise<void> {
    const w = this.webhooks.get(tokenHash);
    if (!w) return;
    w.failureCount = 0;
    w.nextRetryAt = null;
    w.lastError = null;
  }
  async recordWebhookFailure(tokenHash: string, failureCount: number, nextRetryAt: number, lastError: string): Promise<void> {
    const w = this.webhooks.get(tokenHash);
    if (!w) return;
    w.failureCount = failureCount;
    w.nextRetryAt = nextRetryAt;
    w.lastError = lastError;
  }
  async sweepExpiredWebhooks(now: number): Promise<void> {
    for (const [hash, w] of this.webhooks) {
      if (w.expiresAt <= now) this.webhooks.delete(hash);
    }
  }
}
