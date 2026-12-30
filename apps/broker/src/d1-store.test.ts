import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { D1Store } from './d1-store';
import { hashToken } from './tokens';

const here = dirname(fileURLToPath(import.meta.url));
const migrations = join(here, '../migrations');
const migrationSql = readdirSync(migrations)
  .sort()
  .map((file) => readFileSync(join(migrations, file), 'utf8'))
  .join('\n');

function toSqlInput(value: unknown): SQLInputValue {
  if (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'bigint' ||
    value instanceof Uint8Array
  ) {
    return value;
  }
  return String(value);
}

function createSqliteD1(): D1Database {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(migrationSql);

  const makeStmt = (sql: string, params: SQLInputValue[] = []) => {
    const stmt = {
      bind(...values: unknown[]) {
        return makeStmt(sql, values.map(toSqlInput));
      },
      async first<T = unknown>() {
        const row = db.prepare(sql).get(...params);
        return (row ?? null) as T | null;
      },
      async all<T = unknown>() {
        const results = db.prepare(sql).all(...params);
        return { results: results as T[], success: true, meta: {} as D1Meta };
      },
      async run() {
        const info = db.prepare(sql).run(...params);
        return {
          results: [],
          success: true,
          meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } as D1Meta,
        };
      },
    };
    return stmt;
  };

  return {
    prepare(sql: string) {
      return makeStmt(sql) as unknown as D1PreparedStatement;
    },
    async batch(stmts: D1PreparedStatement[]) {
      db.exec('BEGIN');
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        db.exec('COMMIT');
        return out;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },
  } as unknown as D1Database;
}

const ALICE = 'did:plc:alice1234567890abcdef1234';
const BOB = 'did:plc:bob1234567890abcdef123456';
const CAROL = 'did:plc:carol1234567890abcdef1234';
const SPACE = `at:space/${ALICE}/dev.antiphony.space.voice/3kvoice`;
const DEVICE = '6f1c3a52-6b1e-4a53-9a0e-0d5c5a2f7b11';

describe('D1Store (node:sqlite)', () => {
  it('manages namespaced did_lists, multi-list policies, and prunes stale watches', async () => {
    const store = new D1Store(createSqliteD1());
    const now = 1_700_000_000_000;

    await store.syncList(ALICE, 'kinship:support', [BOB], now);
    await store.syncList(ALICE, 'voxpop:vip-callers', [CAROL], now);

    const summaries = await store.listDidLists(ALICE);
    expect(summaries).toEqual([
      { listKey: 'kinship:support', memberCount: 1, updatedAt: now },
      { listKey: 'voxpop:vip-callers', memberCount: 1, updatedAt: now },
    ]);
    expect(await store.listDidLists(ALICE, 'kinship')).toEqual([
      { listKey: 'kinship:support', memberCount: 1, updatedAt: now },
    ]);

    expect([...await store.getMemberListKeys(ALICE, BOB, ['kinship:support', 'voxpop:vip-callers'])]).toEqual(['kinship:support']);

    await store.putSpacePolicy(
      ALICE,
      { kind: 'list', spaceRef: SPACE, listKeys: ['kinship:support', 'voxpop:vip-callers'], allowWrite: true },
      now,
    );
    const loaded = await store.getSpacePolicy(ALICE, SPACE);
    expect(loaded).toEqual({
      kind: 'list',
      ownerDid: ALICE,
      spaceRef: SPACE,
      listKeys: ['kinship:support', 'voxpop:vip-callers'],
      allowWrite: true,
      updatedAt: now,
    });

    const bobTokenHash = await hashToken('bob-watch');
    const carolTokenHash = await hashToken('carol-watch');
    await store.putWatches(
      [
        { tokenHash: bobTokenHash, spaceRef: SPACE, recipientDid: BOB, deviceId: DEVICE },
        { tokenHash: carolTokenHash, spaceRef: SPACE, recipientDid: CAROL, deviceId: DEVICE },
      ],
      now,
    );

    // Clear kinship:support -> Bob's watch is pruned, Carol's stays.
    await store.syncList(ALICE, 'kinship:support', [], now + 1);
    expect(await store.hasWatch(bobTokenHash, SPACE)).toBe(false);
    expect(await store.hasWatch(carolTokenHash, SPACE)).toBe(true);

    // Deleting voxpop:vip-callers removes Carol's watch too.
    expect(await store.deleteList(ALICE, 'voxpop:vip-callers')).toBe(true);
    expect(await store.hasWatch(carolTokenHash, SPACE)).toBe(false);
  });

  it('persists webhook watches, failure backoff, and expiry sweep', async () => {
    const store = new D1Store(createSqliteD1());
    const now = 1_700_000_000_000;
    const tokenHash = await hashToken('hook-tok');

    await store.putWebhookWatches([
      {
        tokenHash,
        callerDid: 'did:web:voxpop.example',
        callbackUrl: 'https://voxpop.example/hook',
        spaceRef: SPACE,
        createdAt: now,
        expiresAt: now + 10_000,
      },
    ]);

    expect(await store.hasWebhookWatch(tokenHash, SPACE, now)).toBe(true);
    expect(await store.hasWebhookWatch(tokenHash, SPACE, now + 10_000)).toBe(false);

    await store.recordWebhookFailure(tokenHash, 2, now + 60_000, 'HTTP 503');
    const afterFail = await store.getWebhookWatchByToken(tokenHash, SPACE);
    expect(afterFail?.failureCount).toBe(2);
    expect(afterFail?.nextRetryAt).toBe(now + 60_000);
    expect(afterFail?.lastError).toBe('HTTP 503');

    await store.recordWebhookSuccess(tokenHash);
    const afterSuccess = await store.getWebhookWatchByToken(tokenHash, SPACE);
    expect(afterSuccess?.failureCount).toBe(0);
    expect(afterSuccess?.nextRetryAt).toBeNull();

    await store.sweepExpiredWebhooks(now + 20_000);
    expect(await store.getWebhookWatchByToken(tokenHash, SPACE)).toBeNull();
  });

  it('persists allowlist space policies', async () => {
    const store = new D1Store(createSqliteD1());
    const now = 1_700_000_000_000;
    await store.putSpacePolicy(
      ALICE,
      { kind: 'allowlist', spaceRef: SPACE, dids: [BOB, CAROL], allowWrite: false },
      now,
    );
    expect(await store.getSpacePolicy(ALICE, SPACE)).toEqual({
      kind: 'allowlist',
      ownerDid: ALICE,
      spaceRef: SPACE,
      dids: [BOB, CAROL],
      allowWrite: false,
      updatedAt: now,
    });
  });

  it('persists who may write apart from who may read, and forgets it when the policy no longer says', async () => {
    const store = new D1Store(createSqliteD1());
    const policy = { kind: 'allowlist' as const, spaceRef: SPACE, dids: [BOB], allowWrite: false };
    for (const writerDids of [[CAROL], []]) {
      await store.putSpacePolicy(ALICE, { ...policy, writerDids }, 1);
      expect(await store.getSpacePolicy(ALICE, SPACE)).toEqual({ ...policy, writerDids, ownerDid: ALICE, updatedAt: 1 });
    }
    await store.putSpacePolicy(ALICE, policy, 2);
    expect(await store.listSpacePolicies(ALICE)).toEqual([{ ...policy, ownerDid: ALICE, updatedAt: 2 }]);
  });
});
