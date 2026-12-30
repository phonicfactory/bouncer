import { z } from 'zod';
import { ListKeySchema, MAX_LIST_MEMBERS, MAX_POLICY_LISTS } from './did-list';
import { DidSchema, SpaceRefSchema } from './space-ref';

/**
 * Composable Space access policies evaluated by `com.atproto.managedspace.checkAccess`.
 * Supports `pair` (1:1 standing spaces), `list` (multi-list expressions over
 * namespaced `did_lists`), and flat `allowlist` policies.
 */
export const PairSpacePolicySchema = z.object({
  kind: z.literal('pair'),
  spaceRef: SpaceRefSchema,
  peerDid: DidSchema,
  allowWrite: z.boolean().default(false),
});

export const ListSpacePolicySchema = z.object({
  kind: z.literal('list'),
  spaceRef: SpaceRefSchema,
  listKeys: z
    .array(ListKeySchema)
    .min(1)
    .max(MAX_POLICY_LISTS)
    .transform((keys) => [...new Set(keys)]),
  allowWrite: z.boolean().default(false),
});

export const AllowlistSpacePolicySchema = z.object({
  kind: z.literal('allowlist'),
  spaceRef: SpaceRefSchema,
  dids: z
    .array(DidSchema)
    .min(1)
    .max(MAX_LIST_MEMBERS)
    .transform((dids) => [...new Set(dids)]),
  allowWrite: z.boolean().default(false),
});

export const SpacePolicySchema = z.discriminatedUnion('kind', [
  PairSpacePolicySchema,
  ListSpacePolicySchema,
  AllowlistSpacePolicySchema,
]);
export type SpacePolicy = z.infer<typeof SpacePolicySchema>;

export const StoredSpacePolicySchema = z.discriminatedUnion('kind', [
  PairSpacePolicySchema.extend({ ownerDid: DidSchema, updatedAt: z.number().int().nonnegative() }),
  ListSpacePolicySchema.extend({ ownerDid: DidSchema, updatedAt: z.number().int().nonnegative() }),
  AllowlistSpacePolicySchema.extend({ ownerDid: DidSchema, updatedAt: z.number().int().nonnegative() }),
]);
export type StoredSpacePolicy = z.infer<typeof StoredSpacePolicySchema>;

export const PutSpacePolicySchema = SpacePolicySchema;
export type PutSpacePolicy = z.infer<typeof PutSpacePolicySchema>;

export const PutSpacePolicyResponseSchema = z.object({
  policy: StoredSpacePolicySchema,
});
export type PutSpacePolicyResponse = z.infer<typeof PutSpacePolicyResponseSchema>;

export const DeleteSpacePolicySchema = z.object({
  spaceRef: SpaceRefSchema,
});
export type DeleteSpacePolicy = z.infer<typeof DeleteSpacePolicySchema>;

export const DeleteSpacePolicyResponseSchema = z.object({
  deleted: z.boolean(),
});
export type DeleteSpacePolicyResponse = z.infer<typeof DeleteSpacePolicyResponseSchema>;

export const ListSpacePoliciesResponseSchema = z.object({
  items: z.array(StoredSpacePolicySchema),
});
export type ListSpacePoliciesResponse = z.infer<typeof ListSpacePoliciesResponseSchema>;

/**
 * Pure policy evaluator for `com.atproto.managedspace.checkAccess`.
 * - `pair`: grants access iff `requesterDid === policy.peerDid`.
 * - `list`: grants access iff `memberListKeys` contains at least one key in `policy.listKeys`.
 * - `allowlist`: grants access iff `requesterDid` is in `policy.dids`.
 */
export function evaluateSpacePolicy(
  policy: SpacePolicy,
  requesterDid: string,
  memberListKeys?: ReadonlySet<string>,
): { read: boolean; write: boolean } {
  if (policy.kind === 'pair') {
    return requesterDid === policy.peerDid
      ? { read: true, write: policy.allowWrite }
      : { read: false, write: false };
  }
  if (policy.kind === 'list') {
    if (!memberListKeys) return { read: false, write: false };
    const matched = policy.listKeys.some((key) => memberListKeys.has(key));
    return matched ? { read: true, write: policy.allowWrite } : { read: false, write: false };
  }
  return policy.dids.includes(requesterDid)
    ? { read: true, write: policy.allowWrite }
    : { read: false, write: false };
}
