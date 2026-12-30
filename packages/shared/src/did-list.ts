import { z } from 'zod';
import { DidSchema } from './space-ref';

/**
 * Namespaced, owner-scoped DID lists (`did_lists`).
 * Examples:
 *   - `kinship:support`, `kinship:sympathy`, `kinship:affinity`, `kinship:clan`
 *   - `voxpop:vip-callers`, `voxpop:show-team`
 *   - `bardcast:patrons`, `bardcast:cohosts`
 *   - `dialer:bypass-dnd`, `dialer:blocked`
 */
export const NAMESPACE_RE = /^[a-z][a-z0-9-]{0,31}$/;
export const LIST_KEY_RE = /^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,63}$/;

export const NamespaceSchema = z.string().regex(NAMESPACE_RE, 'invalid list namespace');

export const ListKeySchema = z
  .string()
  .regex(LIST_KEY_RE, 'listKey must match "<namespace>:<name>" (lowercase alphanumeric, dashes, dots, underscores)');
export type ListKey = z.infer<typeof ListKeySchema>;

export interface ParsedListKey {
  namespace: string;
  name: string;
}

export function parseListKey(key: string): ParsedListKey | null {
  if (!LIST_KEY_RE.test(key)) return null;
  const idx = key.indexOf(':');
  if (idx <= 0) return null;
  return { namespace: key.slice(0, idx), name: key.slice(idx + 1) };
}

export const MAX_LIST_MEMBERS = 1000;
export const MAX_POLICY_LISTS = 16;

export const SyncListSchema = z.object({
  /** Defaults to caller DID when omitted. Cross-owner writes require DID allowlist + namespace grant. */
  ownerDid: DidSchema.optional(),
  listKey: ListKeySchema,
  memberDids: z
    .array(DidSchema)
    .max(MAX_LIST_MEMBERS)
    .transform((dids) => [...new Set(dids)]),
});
export type SyncList = z.infer<typeof SyncListSchema>;

export const SyncListResponseSchema = z.object({
  ownerDid: DidSchema,
  listKey: ListKeySchema,
  count: z.number().int().nonnegative(),
});
export type SyncListResponse = z.infer<typeof SyncListResponseSchema>;

export const DeleteListSchema = z.object({
  /** Defaults to caller DID when omitted. Cross-owner deletes require DID allowlist + namespace grant. */
  ownerDid: DidSchema.optional(),
  listKey: ListKeySchema,
});
export type DeleteList = z.infer<typeof DeleteListSchema>;

export const DeleteListResponseSchema = z.object({
  deleted: z.boolean(),
});
export type DeleteListResponse = z.infer<typeof DeleteListResponseSchema>;

export const ListDidListsQuerySchema = z.object({
  ownerDid: DidSchema.optional(),
  namespace: NamespaceSchema.optional(),
});
export type ListDidListsQuery = z.infer<typeof ListDidListsQuerySchema>;

export const DidListSummarySchema = z.object({
  listKey: ListKeySchema,
  memberCount: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
});
export type DidListSummary = z.infer<typeof DidListSummarySchema>;

export const ListDidListsResponseSchema = z.object({
  ownerDid: DidSchema,
  items: z.array(DidListSummarySchema),
});
export type ListDidListsResponse = z.infer<typeof ListDidListsResponseSchema>;

export const CheckListMembershipSchema = z.object({
  ownerDid: DidSchema,
  memberDid: DidSchema,
  listKeys: z
    .array(ListKeySchema)
    .min(1)
    .max(MAX_POLICY_LISTS)
    .transform((keys) => [...new Set(keys)]),
});
export type CheckListMembership = z.infer<typeof CheckListMembershipSchema>;

export const CheckListMembershipResponseSchema = z.object({
  matched: z.boolean(),
  matchedLists: z.array(ListKeySchema),
});
export type CheckListMembershipResponse = z.infer<typeof CheckListMembershipResponseSchema>;
