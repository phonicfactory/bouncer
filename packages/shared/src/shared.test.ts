import { describe, expect, it } from 'vitest';
import {
  ATPROTO_METHOD,
  BOUNCER_METHOD,
  BOUNCER_NS,
  decodeAllowlistCursor,
  encodeAllowlistCursor,
  evaluateSpacePolicy,
  formatSpaceRef,
  ListKeySchema,
  parseListKey,
  parseSpaceRef,
  RegisterWebhookWatchSchema,
  SpacePolicySchema,
  SpaceRefSchema,
  WebhookEventPayloadSchema,
  WebhookUrlSchema,
} from './index';

const ALICE = 'did:plc:alice1234567890abcdef1234';
const BOB = 'did:plc:bob1234567890abcdef123456';
const SPACE = `at:space/${ALICE}/dev.antiphony.space.voice/3kvoice`;

describe('nsid', () => {
  it('uses com.phonicfactory.bouncer.* root for all Bouncer methods', () => {
    expect(BOUNCER_NS).toBe('com.phonicfactory.bouncer');
    for (const method of Object.values(BOUNCER_METHOD)) {
      expect(method.startsWith(`${BOUNCER_NS}.`)).toBe(true);
    }
    expect(ATPROTO_METHOD.checkAccess).toBe('com.atproto.managedspace.checkAccess');
    expect(ATPROTO_METHOD.confirmRegistration).toBe('com.atproto.space.confirmRegistration');
    expect(ATPROTO_METHOD.notifySpaceUpdate).toBe('com.atproto.space.notifySpaceUpdate');
  });
});

describe('space-ref', () => {
  it('parses and formats neutral space refs across apps', () => {
    const parsed = parseSpaceRef(SPACE);
    expect(parsed).toEqual({
      authority: ALICE,
      type: 'dev.antiphony.space.voice',
      skey: '3kvoice',
    });
    expect(formatSpaceRef(parsed!)).toBe(SPACE);
    expect(SpaceRefSchema.safeParse(SPACE).success).toBe(true);
    expect(SpaceRefSchema.safeParse(`at:space/${ALICE}/app.kinship.space.channel/abc`).success).toBe(true);
  });

  it('rejects malformed space refs', () => {
    expect(parseSpaceRef('not-a-space')).toBeNull();
    expect(parseSpaceRef(`at:space/${ALICE}/badnsid/abc`)).toBeNull();
    expect(parseSpaceRef(`at:space/${ALICE}/dev.a.b/..`)).toBeNull();
    expect(parseSpaceRef(`at:space/${ALICE}/dev.a.b/abc/extra`)).toBeNull();
  });
});

describe('did-list', () => {
  it('parses valid namespaced list keys', () => {
    expect(parseListKey('kinship:support')).toEqual({ namespace: 'kinship', name: 'support' });
    expect(parseListKey('voxpop:vip-callers')).toEqual({ namespace: 'voxpop', name: 'vip-callers' });
    expect(parseListKey('dialer:bypass_dnd.v2')).toEqual({ namespace: 'dialer', name: 'bypass_dnd.v2' });
  });

  it('rejects invalid list keys', () => {
    expect(ListKeySchema.safeParse('support').success).toBe(false);
    expect(ListKeySchema.safeParse('Kinship:support').success).toBe(false);
    expect(ListKeySchema.safeParse(':support').success).toBe(false);
    expect(ListKeySchema.safeParse('kinship:').success).toBe(false);
    expect(ListKeySchema.safeParse('a:b:c').success).toBe(false);
  });
});

describe('policy', () => {
  it('evaluates pair policies', () => {
    const policy = SpacePolicySchema.parse({
      kind: 'pair',
      spaceRef: SPACE,
      peerDid: BOB,
      allowWrite: true,
    });
    expect(evaluateSpacePolicy(policy, BOB)).toEqual({ read: true, write: true });
    expect(evaluateSpacePolicy(policy, ALICE)).toEqual({ read: false, write: false });
  });

  it('evaluates multi-list policies', () => {
    const policy = SpacePolicySchema.parse({
      kind: 'list',
      spaceRef: SPACE,
      listKeys: ['kinship:support', 'voxpop:vip-callers', 'kinship:support'],
      allowWrite: false,
    });
    expect(policy.kind === 'list' && policy.listKeys).toEqual(['kinship:support', 'voxpop:vip-callers']);
    expect(evaluateSpacePolicy(policy, BOB, new Set(['voxpop:vip-callers']))).toEqual({ read: true, write: false });
    expect(evaluateSpacePolicy(policy, BOB, new Set(['bardcast:patrons']))).toEqual({ read: false, write: false });
    expect(evaluateSpacePolicy(policy, BOB)).toEqual({ read: false, write: false });
  });

  it('evaluates flat allowlist policies', () => {
    const policy = SpacePolicySchema.parse({
      kind: 'allowlist',
      spaceRef: SPACE,
      dids: [BOB, BOB],
      allowWrite: true,
    });
    expect(policy.kind === 'allowlist' && policy.dids).toEqual([BOB]);
    expect(evaluateSpacePolicy(policy, BOB)).toEqual({ read: true, write: true });
    expect(evaluateSpacePolicy(policy, ALICE)).toEqual({ read: false, write: false });
  });

  it('decides reading and writing separately when an allowlist names its writers', () => {
    const base = { kind: 'allowlist', spaceRef: SPACE, dids: [ALICE], allowWrite: true };
    const policy = SpacePolicySchema.parse({ ...base, writerDids: [BOB, BOB] });
    expect(policy.kind === 'allowlist' && policy.writerDids).toEqual([BOB]);
    expect(evaluateSpacePolicy(policy, BOB)).toEqual({ read: false, write: true });
    // allowWrite doesn't give readers a way round the list.
    expect(evaluateSpacePolicy(policy, ALICE)).toEqual({ read: true, write: false });
    expect(evaluateSpacePolicy(policy, 'did:plc:nobody')).toEqual({ read: false, write: false });
    expect(evaluateSpacePolicy(SpacePolicySchema.parse({ ...base, writerDids: [] }), ALICE)).toEqual({ read: true, write: false });
  });
});

describe('watch & allowlist cursors', () => {
  it('requires https:// for webhook callback URLs', () => {
    expect(WebhookUrlSchema.safeParse('https://voxpop.example/hooks/bouncer').success).toBe(true);
    expect(WebhookUrlSchema.safeParse('http://voxpop.example/hooks/bouncer').success).toBe(false);
    expect(WebhookUrlSchema.safeParse('ftp://voxpop.example/hooks').success).toBe(false);
  });

  it('keeps webhook event payloads strictly content-free', () => {
    expect(WebhookEventPayloadSchema.safeParse({ spaceRef: SPACE, rev: '3krev' }).success).toBe(true);
    expect(WebhookEventPayloadSchema.safeParse({ spaceRef: SPACE, rev: null }).success).toBe(true);
    expect(
      WebhookEventPayloadSchema.safeParse({ spaceRef: SPACE, rev: '3krev', message: 'secret' }).success,
    ).toBe(false);
  });

  it('deduplicates spaceRefs in RegisterWebhookWatchSchema', () => {
    const parsed = RegisterWebhookWatchSchema.parse({
      callbackUrl: 'https://example.com/hook',
      spaceRefs: [SPACE, SPACE],
    });
    expect(parsed.spaceRefs).toEqual([SPACE]);
  });

  it('round-trips allowlist cursors', () => {
    const encoded = encodeAllowlistCursor({ spaceRef: SPACE, did: BOB });
    expect(decodeAllowlistCursor(encoded)).toEqual({ spaceRef: SPACE, did: BOB });
    expect(decodeAllowlistCursor('not valid!')).toBeNull();
  });
});
