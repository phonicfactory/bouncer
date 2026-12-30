import {
  type AllowlistEntry,
  AllowlistEntrySchema,
  type DidListSummary,
  DidListSummarySchema,
  type Invite,
  InviteSchema,
  MAX_INVITE_TTL_S,
  type PushDevice,
  PushDeviceSchema,
  type SealedVcf,
  SealedVcfSchema,
  type SpaceChange,
  SpaceChangeSchema,
  type SpacePolicy,
  type StoredSpacePolicy,
  StoredSpacePolicySchema,
  type WebhookWatchSummary,
  WebhookWatchSummarySchema,
} from '@phonicfactory/bouncer-shared';
import { z } from 'zod';
import type { AllowlistQuery, BouncerStore, PendingRequest, Watch, WebhookWatch } from './store';

const InviteRow = z.object({
  issuer_did: z.string(),
  bundle_id: z.string(),
  space_refs: z.string(),
  max_uses: z.number(),
  uses: z.number(),
  created_at: z.number(),
  expires_at: z.number(),
  approval_mode: z.string(),
  allow_vcf_fallback: z.number(),
});

const PendingRow = z.object({
  id: z.string(),
  issuer_did: z.string(),
  requester_did: z.string(),
  bundle_id: z.string(),
  space_refs: z.string(),
  created_at: z.number(),
  status: z.enum(['pending', 'approved', 'denied']),
});

const WatchRow = z.object({ token_hash: z.string(), space_ref: z.string(), recipient_did: z.string(), device_id: z.string() });
const ChangeRow = z.object({ space_ref: z.string(), changed_at: z.number() });
const AllowlistRow = z.object({ space_ref: z.string(), allowed_did: z.string(), granted_at: z.number() });
const PolicyRow = z.object({
  owner_did: z.string(),
  space_ref: z.string(),
  kind: z.enum(['pair', 'list', 'allowlist']),
  peer_did: z.string().nullable(),
  list_keys: z.string().nullable(),
  allowlist_dids: z.string().nullable(),
  writer_dids: z.string().nullable(),
  allow_write: z.number(),
  updated_at: z.number(),
});
const DidListSummaryRow = z.object({ list_key: z.string(), member_count: z.number().int(), updated_at: z.number().int() });
const ListKeyRow = z.object({ list_key: z.string() });
const DeviceRow = z.object({
  did: z.string(),
  device_id: z.string(),
  platform: z.string(),
  push_token: z.string(),
  updated_at: z.number(),
});
const WebhookRow = z.object({
  token_hash: z.string(),
  caller_did: z.string(),
  callback_url: z.string(),
  space_ref: z.string(),
  created_at: z.number(),
  expires_at: z.number(),
  failure_count: z.number().int(),
  next_retry_at: z.number().nullable(),
  last_error: z.string().nullable(),
});

const stringArray = (s: string) => z.array(z.string()).parse(JSON.parse(s));

function toPolicy(row: unknown): StoredSpacePolicy {
  const r = PolicyRow.parse(row);
  if (r.kind === 'pair') {
    return StoredSpacePolicySchema.parse({
      kind: 'pair',
      ownerDid: r.owner_did,
      spaceRef: r.space_ref,
      peerDid: r.peer_did,
      allowWrite: r.allow_write === 1,
      updatedAt: r.updated_at,
    });
  }
  if (r.kind === 'list') {
    return StoredSpacePolicySchema.parse({
      kind: 'list',
      ownerDid: r.owner_did,
      spaceRef: r.space_ref,
      listKeys: r.list_keys ? stringArray(r.list_keys) : [],
      allowWrite: r.allow_write === 1,
      updatedAt: r.updated_at,
    });
  }
  return StoredSpacePolicySchema.parse({
    kind: 'allowlist',
    ownerDid: r.owner_did,
    spaceRef: r.space_ref,
    dids: r.allowlist_dids ? stringArray(r.allowlist_dids) : [],
    allowWrite: r.allow_write === 1,
    ...(r.writer_dids !== null ? { writerDids: stringArray(r.writer_dids) } : {}),
    updatedAt: r.updated_at,
  });
}

function toDevice(row: unknown): PushDevice {
  const r = DeviceRow.parse(row);
  return PushDeviceSchema.parse({
    did: r.did,
    deviceId: r.device_id,
    platform: r.platform,
    pushToken: r.push_token,
    updatedAt: r.updated_at,
  });
}

function toInvite(row: unknown): Invite {
  const r = InviteRow.parse(row);
  return InviteSchema.parse({
    issuerDid: r.issuer_did,
    bundleId: r.bundle_id,
    spaceRefs: stringArray(r.space_refs),
    maxUses: r.max_uses,
    uses: r.uses,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    approvalMode: r.approval_mode,
    allowVcfFallback: r.allow_vcf_fallback === 1,
  });
}

function toPending(row: unknown): PendingRequest {
  const r = PendingRow.parse(row);
  return {
    id: r.id,
    issuerDid: r.issuer_did,
    requesterDid: r.requester_did,
    bundleId: r.bundle_id,
    spaceRefs: stringArray(r.space_refs),
    createdAt: r.created_at,
    status: r.status,
  };
}

function toWebhook(row: unknown): WebhookWatch {
  const r = WebhookRow.parse(row);
  return {
    tokenHash: r.token_hash,
    callerDid: r.caller_did,
    callbackUrl: r.callback_url,
    spaceRef: r.space_ref,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    failureCount: r.failure_count,
    nextRetryAt: r.next_retry_at,
    lastError: r.last_error,
  };
}

export class D1Store implements BouncerStore {
  constructor(private db: D1Database) {}

  private async pruneWatchStatements(ownerDid: string, listKey: string): Promise<D1PreparedStatement[]> {
    const { results } = await this.db
      .prepare("SELECT space_ref, list_keys FROM space_policies WHERE owner_did = ? AND kind = 'list'")
      .bind(ownerDid)
      .all();

    const stmts: D1PreparedStatement[] = [];
    for (const row of results) {
      const p = z.object({ space_ref: z.string(), list_keys: z.string().nullable() }).parse(row);
      const keys = p.list_keys ? stringArray(p.list_keys) : [];
      if (!keys.includes(listKey) || keys.length === 0) continue;
      stmts.push(
        this.db
          .prepare(
            `DELETE FROM space_watches
             WHERE space_ref = ? AND recipient_did != ?
               AND recipient_did NOT IN (
                 SELECT allowed_did FROM allowlist WHERE issuer_did = ? AND space_ref = ?
               )
               AND recipient_did NOT IN (
                 SELECT member_did FROM did_lists WHERE owner_did = ? AND list_key IN (${keys.map(() => '?').join(', ')})
               )`,
          )
          .bind(p.space_ref, ownerDid, ownerDid, p.space_ref, ownerDid, ...keys),
      );
    }
    return stmts;
  }

  async putInvite(h: string, i: Invite) {
    await this.db
      .prepare(
        `INSERT INTO invites (token_hash, issuer_did, bundle_id, space_refs, max_uses, uses, created_at, expires_at, approval_mode, allow_vcf_fallback)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(h, i.issuerDid, i.bundleId, JSON.stringify(i.spaceRefs), i.maxUses, i.uses, i.createdAt, i.expiresAt, i.approvalMode, i.allowVcfFallback ? 1 : 0)
      .run();
  }

  async getInvite(h: string) {
    const row = await this.db.prepare('SELECT * FROM invites WHERE token_hash = ?').bind(h).first();
    return row ? toInvite(row) : null;
  }

  async consumeInvite(h: string, now: number) {
    const row = await this.db
      .prepare('UPDATE invites SET uses = uses + 1 WHERE token_hash = ? AND uses < max_uses AND expires_at > ? RETURNING *')
      .bind(h, now)
      .first();
    return row ? toInvite(row) : null;
  }

  async putSealedVcf(h: string, v: SealedVcf) {
    await this.db.prepare('INSERT INTO sealed_vcfs (token_hash, iv, ciphertext) VALUES (?, ?, ?)').bind(h, v.iv, v.ciphertext).run();
  }

  async takeSealedVcf(h: string) {
    const row = await this.db.prepare('DELETE FROM sealed_vcfs WHERE token_hash = ? RETURNING iv, ciphertext').bind(h).first();
    return row ? SealedVcfSchema.parse(row) : null;
  }

  async allow(i: string, spaceRefs: string[], d: string, now: number) {
    if (spaceRefs.length === 0) return;
    await this.db.batch(
      spaceRefs.map((r) =>
        this.db.prepare('INSERT OR IGNORE INTO allowlist (issuer_did, space_ref, allowed_did, granted_at) VALUES (?, ?, ?, ?)').bind(i, r, d, now),
      ),
    );
  }

  async disallow(i: string, spaceRefs: string[], d: string, now: number) {
    if (spaceRefs.length === 0) return;
    await this.db.batch(
      spaceRefs.flatMap((r) => [
        this.db.prepare('DELETE FROM allowlist WHERE issuer_did = ? AND space_ref = ? AND allowed_did = ?').bind(i, r, d),
        this.db.prepare('DELETE FROM space_watches WHERE space_ref = ? AND recipient_did = ?').bind(r, d),
        this.db
          .prepare(
            `INSERT INTO revocations (issuer_did, space_ref, revoked_did, revoked_at) VALUES (?, ?, ?, ?)
             ON CONFLICT (issuer_did, space_ref, revoked_did) DO UPDATE SET revoked_at = excluded.revoked_at`,
          )
          .bind(i, r, d, now),
      ]),
    );
  }

  async revokedSince(i: string, spaceRefs: string[], d: string, since: number) {
    if (spaceRefs.length === 0) return false;
    const row = await this.db
      .prepare(
        `SELECT 1 AS ok FROM revocations
         WHERE issuer_did = ? AND revoked_did = ? AND revoked_at >= ? AND space_ref IN (${spaceRefs.map(() => '?').join(', ')}) LIMIT 1`,
      )
      .bind(i, d, since, ...spaceRefs)
      .first();
    return row !== null;
  }

  async sweepRevocations(now: number) {
    await this.db.prepare('DELETE FROM revocations WHERE revoked_at < ?').bind(now - MAX_INVITE_TTL_S * 1000).run();
  }

  async isAllowed(i: string, r: string, d: string) {
    const row = await this.db
      .prepare('SELECT 1 AS ok FROM allowlist WHERE issuer_did = ? AND space_ref = ? AND allowed_did = ?')
      .bind(i, r, d)
      .first();
    return row !== null;
  }

  async listAllowlist(issuerDid: string, query: AllowlistQuery): Promise<AllowlistEntry[]> {
    if (query.limit <= 0) return [];
    const { spaceRef, did, after } = query;
    const clauses: string[] = ['issuer_did = ?'];
    const params: unknown[] = [issuerDid];

    if (spaceRef !== undefined && did !== undefined) {
      if (after && (spaceRef < after.spaceRef || (spaceRef === after.spaceRef && did <= after.did))) return [];
      clauses.push('space_ref = ?', 'allowed_did = ?');
      params.push(spaceRef, did);
    } else if (spaceRef !== undefined) {
      if (after && spaceRef < after.spaceRef) return [];
      clauses.push('space_ref = ?');
      params.push(spaceRef);
      if (after && spaceRef === after.spaceRef) {
        clauses.push('allowed_did > ?');
        params.push(after.did);
      }
    } else if (did !== undefined) {
      clauses.push('allowed_did = ?');
      params.push(did);
      if (after) {
        clauses.push(did <= after.did ? 'space_ref > ?' : 'space_ref >= ?');
        params.push(after.spaceRef);
      }
    } else if (after) {
      clauses.push('(space_ref, allowed_did) > (?, ?)');
      params.push(after.spaceRef, after.did);
    }

    params.push(query.limit);
    const { results } = await this.db
      .prepare(
        `SELECT space_ref, allowed_did, granted_at FROM allowlist WHERE ${clauses.join(' AND ')} ORDER BY space_ref ASC, allowed_did ASC LIMIT ?`,
      )
      .bind(...params)
      .all();
    return results.map((row) => {
      const r = AllowlistRow.parse(row);
      return AllowlistEntrySchema.parse({ spaceRef: r.space_ref, did: r.allowed_did, grantedAt: r.granted_at });
    });
  }

  async putPending(p: PendingRequest) {
    await this.db
      .prepare('INSERT INTO pending_requests (id, issuer_did, requester_did, bundle_id, space_refs, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(p.id, p.issuerDid, p.requesterDid, p.bundleId, JSON.stringify(p.spaceRefs), p.createdAt, p.status)
      .run();
  }

  async getPending(id: string) {
    const row = await this.db.prepare('SELECT * FROM pending_requests WHERE id = ?').bind(id).first();
    return row ? toPending(row) : null;
  }

  async listPending(i: string) {
    const { results } = await this.db
      .prepare("SELECT * FROM pending_requests WHERE issuer_did = ? AND status = 'pending' ORDER BY created_at")
      .bind(i)
      .all();
    return results.map(toPending);
  }

  async setPendingStatus(id: string, status: 'approved' | 'denied') {
    await this.db.prepare('UPDATE pending_requests SET status = ? WHERE id = ?').bind(status, id).run();
  }

  async putWatches(watches: Watch[], now: number) {
    if (watches.length === 0) return;
    await this.db.batch(
      watches.map((w) =>
        this.db
          .prepare(
            `INSERT INTO space_watches (token_hash, space_ref, recipient_did, device_id, created_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (recipient_did, device_id, space_ref) DO UPDATE SET token_hash = excluded.token_hash`,
          )
          .bind(w.tokenHash, w.spaceRef, w.recipientDid, w.deviceId, now),
      ),
    );
  }

  async hasWatch(h: string, r: string) {
    return (await this.db.prepare('SELECT 1 AS ok FROM space_watches WHERE token_hash = ? AND space_ref = ?').bind(h, r).first()) !== null;
  }

  async countWatches(d: string, deviceId: string) {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS count FROM space_watches WHERE recipient_did = ? AND device_id = ?')
      .bind(d, deviceId)
      .first();
    return z.object({ count: z.number().int() }).parse(row).count;
  }

  async listWatchedSpaceRefs(d: string, deviceId: string) {
    const { results } = await this.db
      .prepare('SELECT space_ref FROM space_watches WHERE recipient_did = ? AND device_id = ?')
      .bind(d, deviceId)
      .all();
    return results.map((row) => z.object({ space_ref: z.string() }).parse(row).space_ref);
  }

  async deleteWatches(d: string, deviceId: string, spaceRefs: readonly string[]) {
    if (spaceRefs.length === 0) return;
    await this.db
      .prepare(`DELETE FROM space_watches WHERE recipient_did = ? AND device_id = ? AND space_ref IN (${spaceRefs.map(() => '?').join(', ')})`)
      .bind(d, deviceId, ...spaceRefs)
      .run();
  }

  async markChanged(h: string, r: string, now: number): Promise<Watch | null> {
    const row = await this.db
      .prepare('UPDATE space_watches SET changed_at = MAX(?, COALESCE(changed_at, 0) + 1) WHERE token_hash = ? AND space_ref = ? RETURNING *')
      .bind(now, h, r)
      .first();
    if (!row) return null;
    const w = WatchRow.parse(row);
    return { tokenHash: w.token_hash, spaceRef: w.space_ref, recipientDid: w.recipient_did, deviceId: w.device_id };
  }

  async listChanges(d: string, deviceId: string, limit: number) {
    const { results } = await this.db
      .prepare('SELECT space_ref, changed_at FROM space_watches WHERE recipient_did = ? AND device_id = ? AND changed_at IS NOT NULL ORDER BY changed_at LIMIT ?')
      .bind(d, deviceId, limit)
      .all();
    return results.map((row) => {
      const r = ChangeRow.parse(row);
      return SpaceChangeSchema.parse({ spaceRef: r.space_ref, changedAt: r.changed_at });
    });
  }

  async ackChanges(d: string, deviceId: string, changes: SpaceChange[]) {
    if (changes.length === 0) return;
    await this.db.batch(
      changes.map((c) =>
        this.db
          .prepare('UPDATE space_watches SET changed_at = NULL WHERE recipient_did = ? AND device_id = ? AND space_ref = ? AND changed_at <= ?')
          .bind(d, deviceId, c.spaceRef, c.changedAt),
      ),
    );
  }

  async putDevice(device: PushDevice) {
    await this.db.batch([
      this.db
        .prepare('DELETE FROM push_devices WHERE push_token = ? AND NOT (did = ? AND device_id = ?)')
        .bind(device.pushToken, device.did, device.deviceId),
      this.db
        .prepare(
          `INSERT INTO push_devices (did, device_id, platform, push_token, updated_at) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT (did, device_id) DO UPDATE SET platform = excluded.platform, push_token = excluded.push_token, updated_at = excluded.updated_at`,
        )
        .bind(device.did, device.deviceId, device.platform, device.pushToken, device.updatedAt),
    ]);
  }

  async deleteDevice(did: string, deviceId: string) {
    await this.db.prepare('DELETE FROM push_devices WHERE did = ? AND device_id = ?').bind(did, deviceId).run();
  }

  async deleteDevicesByToken(pushTokens: readonly string[]) {
    if (pushTokens.length === 0) return;
    await this.db
      .prepare(`DELETE FROM push_devices WHERE push_token IN (${pushTokens.map(() => '?').join(', ')})`)
      .bind(...pushTokens)
      .run();
  }

  async getDevice(did: string, deviceId: string) {
    const row = await this.db
      .prepare('SELECT did, device_id, platform, push_token, updated_at FROM push_devices WHERE did = ? AND device_id = ?')
      .bind(did, deviceId)
      .first();
    return row ? toDevice(row) : null;
  }

  async listDevices(did: string) {
    const { results } = await this.db
      .prepare('SELECT did, device_id, platform, push_token, updated_at FROM push_devices WHERE did = ? ORDER BY device_id ASC')
      .bind(did)
      .all();
    return results.map(toDevice);
  }

  async putSpacePolicy(ownerDid: string, policy: SpacePolicy, now: number): Promise<StoredSpacePolicy> {
    const peerDid = policy.kind === 'pair' ? policy.peerDid : null;
    const listKeys = policy.kind === 'list' ? JSON.stringify(policy.listKeys) : null;
    const allowlistDids = policy.kind === 'allowlist' ? JSON.stringify(policy.dids) : null;
    const writerDids = policy.kind === 'allowlist' && policy.writerDids ? JSON.stringify(policy.writerDids) : null;
    const allowWrite = policy.allowWrite ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO space_policies (owner_did, space_ref, kind, peer_did, list_keys, allowlist_dids, writer_dids, allow_write, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (owner_did, space_ref) DO UPDATE SET
           kind = excluded.kind,
           peer_did = excluded.peer_did,
           list_keys = excluded.list_keys,
           allowlist_dids = excluded.allowlist_dids,
           writer_dids = excluded.writer_dids,
           allow_write = excluded.allow_write,
           updated_at = excluded.updated_at`,
      )
      .bind(ownerDid, policy.spaceRef, policy.kind, peerDid, listKeys, allowlistDids, writerDids, allowWrite, now)
      .run();
    return { ...policy, ownerDid, updatedAt: now };
  }

  async getSpacePolicy(ownerDid: string, spaceRef: string): Promise<StoredSpacePolicy | null> {
    const row = await this.db
      .prepare(
        'SELECT owner_did, space_ref, kind, peer_did, list_keys, allowlist_dids, writer_dids, allow_write, updated_at FROM space_policies WHERE owner_did = ? AND space_ref = ?',
      )
      .bind(ownerDid, spaceRef)
      .first();
    return row ? toPolicy(row) : null;
  }

  async deleteSpacePolicy(ownerDid: string, spaceRef: string): Promise<boolean> {
    const [del] = await this.db.batch([
      this.db.prepare('DELETE FROM space_policies WHERE owner_did = ? AND space_ref = ?').bind(ownerDid, spaceRef),
      this.db.prepare('DELETE FROM space_watches WHERE space_ref = ? AND recipient_did != ?').bind(spaceRef, ownerDid),
    ]);
    return (del?.meta.changes ?? 0) > 0;
  }

  async listSpacePolicies(ownerDid: string): Promise<StoredSpacePolicy[]> {
    const { results } = await this.db
      .prepare(
        'SELECT owner_did, space_ref, kind, peer_did, list_keys, allowlist_dids, writer_dids, allow_write, updated_at FROM space_policies WHERE owner_did = ? ORDER BY space_ref ASC',
      )
      .bind(ownerDid)
      .all();
    return results.map(toPolicy);
  }

  async syncList(ownerDid: string, listKey: string, memberDids: readonly string[], now: number): Promise<void> {
    const pruneStmts = await this.pruneWatchStatements(ownerDid, listKey);
    const stmts: D1PreparedStatement[] = [
      this.db.prepare('DELETE FROM did_lists WHERE owner_did = ? AND list_key = ?').bind(ownerDid, listKey),
      ...memberDids.map((memberDid) =>
        this.db
          .prepare('INSERT INTO did_lists (owner_did, list_key, member_did, updated_at) VALUES (?, ?, ?, ?)')
          .bind(ownerDid, listKey, memberDid, now),
      ),
      ...pruneStmts,
    ];
    await this.db.batch(stmts);
  }

  async deleteList(ownerDid: string, listKey: string): Promise<boolean> {
    const pruneStmts = await this.pruneWatchStatements(ownerDid, listKey);
    const [del] = await this.db.batch([
      this.db.prepare('DELETE FROM did_lists WHERE owner_did = ? AND list_key = ?').bind(ownerDid, listKey),
      ...pruneStmts,
    ]);
    return (del?.meta.changes ?? 0) > 0;
  }

  async listDidLists(ownerDid: string, namespace?: string): Promise<DidListSummary[]> {
    const sql = namespace
      ? 'SELECT list_key, COUNT(*) AS member_count, MAX(updated_at) AS updated_at FROM did_lists WHERE owner_did = ? AND list_key LIKE ? GROUP BY list_key ORDER BY list_key ASC'
      : 'SELECT list_key, COUNT(*) AS member_count, MAX(updated_at) AS updated_at FROM did_lists WHERE owner_did = ? GROUP BY list_key ORDER BY list_key ASC';
    const stmt = namespace
      ? this.db.prepare(sql).bind(ownerDid, `${namespace}:%`)
      : this.db.prepare(sql).bind(ownerDid);
    const { results } = await stmt.all();
    return results.map((row) => {
      const r = DidListSummaryRow.parse(row);
      return DidListSummarySchema.parse({ listKey: r.list_key, memberCount: r.member_count, updatedAt: r.updated_at });
    });
  }

  async getMemberListKeys(ownerDid: string, memberDid: string, listKeys?: readonly string[]): Promise<Set<string>> {
    if (listKeys && listKeys.length === 0) return new Set();
    const stmt = listKeys
      ? this.db
          .prepare(
            `SELECT list_key FROM did_lists WHERE owner_did = ? AND member_did = ? AND list_key IN (${listKeys.map(() => '?').join(', ')})`,
          )
          .bind(ownerDid, memberDid, ...listKeys)
      : this.db.prepare('SELECT list_key FROM did_lists WHERE owner_did = ? AND member_did = ?').bind(ownerDid, memberDid);
    const { results } = await stmt.all();
    return new Set(results.map((row) => ListKeyRow.parse(row).list_key));
  }

  async putWebhookWatches(
    watches: Pick<WebhookWatch, 'tokenHash' | 'callerDid' | 'callbackUrl' | 'spaceRef' | 'createdAt' | 'expiresAt'>[],
  ): Promise<void> {
    if (watches.length === 0) return;
    await this.db.batch(
      watches.flatMap((w) => [
        this.db
          .prepare('DELETE FROM webhook_watches WHERE caller_did = ? AND callback_url = ? AND space_ref = ?')
          .bind(w.callerDid, w.callbackUrl, w.spaceRef),
        this.db
          .prepare(
            `INSERT INTO webhook_watches (token_hash, caller_did, callback_url, space_ref, created_at, expires_at, failure_count, next_retry_at, last_error)
             VALUES (?, ?, ?, ?, ?, ?, 0, NULL, NULL)`,
          )
          .bind(w.tokenHash, w.callerDid, w.callbackUrl, w.spaceRef, w.createdAt, w.expiresAt),
      ]),
    );
  }

  async hasWebhookWatch(tokenHash: string, spaceRef: string, now: number): Promise<boolean> {
    const row = await this.db
      .prepare('SELECT 1 AS ok FROM webhook_watches WHERE token_hash = ? AND space_ref = ? AND expires_at > ?')
      .bind(tokenHash, spaceRef, now)
      .first();
    return row !== null;
  }

  async getWebhookWatchByToken(tokenHash: string, spaceRef: string): Promise<WebhookWatch | null> {
    const row = await this.db
      .prepare('SELECT * FROM webhook_watches WHERE token_hash = ? AND space_ref = ?')
      .bind(tokenHash, spaceRef)
      .first();
    return row ? toWebhook(row) : null;
  }

  async listWebhookWatchKeys(callerDid: string, callbackUrl: string): Promise<string[]> {
    const { results } = await this.db
      .prepare('SELECT space_ref FROM webhook_watches WHERE caller_did = ? AND callback_url = ?')
      .bind(callerDid, callbackUrl)
      .all();
    return results.map((row) => z.object({ space_ref: z.string() }).parse(row).space_ref);
  }

  async countWebhookWatches(callerDid: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS count FROM webhook_watches WHERE caller_did = ?')
      .bind(callerDid)
      .first();
    return z.object({ count: z.number().int() }).parse(row).count;
  }

  async deleteWebhookWatches(callerDid: string, callbackUrl: string, spaceRefs: readonly string[]): Promise<void> {
    if (spaceRefs.length === 0) return;
    await this.db
      .prepare(
        `DELETE FROM webhook_watches WHERE caller_did = ? AND callback_url = ? AND space_ref IN (${spaceRefs.map(() => '?').join(', ')})`,
      )
      .bind(callerDid, callbackUrl, ...spaceRefs)
      .run();
  }

  async deleteWebhookWatchByToken(tokenHash: string): Promise<void> {
    await this.db.prepare('DELETE FROM webhook_watches WHERE token_hash = ?').bind(tokenHash).run();
  }

  async listWebhookWatches(callerDid: string): Promise<WebhookWatchSummary[]> {
    const { results } = await this.db
      .prepare(
        'SELECT caller_did, callback_url, space_ref, expires_at, failure_count, next_retry_at, last_error FROM webhook_watches WHERE caller_did = ? ORDER BY space_ref ASC, callback_url ASC',
      )
      .bind(callerDid)
      .all();
    return results.map((row) => {
      const r = WebhookRow.omit({ token_hash: true, created_at: true }).parse(row);
      return WebhookWatchSummarySchema.parse({
        callerDid: r.caller_did,
        callbackUrl: r.callback_url,
        spaceRef: r.space_ref,
        expiresAt: r.expires_at,
        failureCount: r.failure_count,
        nextRetryAt: r.next_retry_at,
        lastError: r.last_error,
      });
    });
  }

  async recordWebhookSuccess(tokenHash: string): Promise<void> {
    await this.db
      .prepare('UPDATE webhook_watches SET failure_count = 0, next_retry_at = NULL, last_error = NULL WHERE token_hash = ?')
      .bind(tokenHash)
      .run();
  }

  async recordWebhookFailure(tokenHash: string, failureCount: number, nextRetryAt: number, lastError: string): Promise<void> {
    await this.db
      .prepare('UPDATE webhook_watches SET failure_count = ?, next_retry_at = ?, last_error = ? WHERE token_hash = ?')
      .bind(failureCount, nextRetryAt, lastError, tokenHash)
      .run();
  }

  async sweepExpiredWebhooks(now: number): Promise<void> {
    await this.db.prepare('DELETE FROM webhook_watches WHERE expires_at <= ?').bind(now).run();
  }
}
