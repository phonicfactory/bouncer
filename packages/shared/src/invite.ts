import { z } from 'zod';
import { DidSchema, SpaceRefSchema } from './space-ref';

export const MAX_VCF_BYTES = 4096;
export const MAX_INVITE_TTL_S = 30 * 86_400;

export const ApprovalModeSchema = z.enum(['auto', 'manual']);
export type ApprovalMode = z.infer<typeof ApprovalModeSchema>;

const b64url = z.string().regex(/^[A-Za-z0-9_-]+$/, 'not base64url');

/** Ciphertext only; the key travels in the URL fragment and never reaches Bouncer. */
export const SealedVcfSchema = z.object({
  iv: b64url.length(16),
  ciphertext: b64url.max(Math.ceil(((MAX_VCF_BYTES + 16) * 4) / 3)),
});
export type SealedVcf = z.infer<typeof SealedVcfSchema>;

export const CreateInviteSchema = z
  .object({
    bundleId: z.string().min(1).max(64),
    spaceRefs: z.array(SpaceRefSchema).min(1).max(32),
    maxUses: z.number().int().min(1).max(1000),
    ttlSeconds: z.number().int().min(60).max(MAX_INVITE_TTL_S),
    approvalMode: ApprovalModeSchema,
    allowVcfFallback: z.boolean().default(false),
    sealedVcf: SealedVcfSchema.optional(),
  })
  .refine((v) => !v.sealedVcf || v.allowVcfFallback, {
    message: 'sealedVcf requires allowVcfFallback',
    path: ['sealedVcf'],
  });
export type CreateInvite = z.infer<typeof CreateInviteSchema>;

export const CreateInviteResponseSchema = z.object({
  token: z.string(),
  url: z.string().url(),
  expiresAt: z.number().int().nonnegative(),
});
export type CreateInviteResponse = z.infer<typeof CreateInviteResponseSchema>;

export const InviteSchema = z.object({
  issuerDid: DidSchema,
  bundleId: z.string().min(1).max(64),
  spaceRefs: z.array(SpaceRefSchema).min(1).max(32),
  maxUses: z.number().int().min(1),
  uses: z.number().int().min(0),
  createdAt: z.number().int(),
  expiresAt: z.number().int(),
  approvalMode: ApprovalModeSchema,
  allowVcfFallback: z.boolean(),
});
export type Invite = z.infer<typeof InviteSchema>;

export const RedeemInviteSchema = z.object({
  token: z.string().min(1).max(512),
});
export type RedeemInvite = z.infer<typeof RedeemInviteSchema>;

export const RedeemInviteResponseSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('granted'),
    issuerDid: DidSchema,
    spaceRefs: z.array(SpaceRefSchema),
  }),
  z.object({
    status: z.literal('pending'),
    requestId: z.string(),
  }),
]);
export type RedeemInviteResponse = z.infer<typeof RedeemInviteResponseSchema>;

export const PendingRequestSchema = z.object({
  id: z.string(),
  issuerDid: DidSchema,
  requesterDid: DidSchema,
  bundleId: z.string(),
  spaceRefs: z.array(SpaceRefSchema),
  createdAt: z.number().int(),
  status: z.enum(['pending', 'approved', 'denied']),
});
export type PendingRequest = z.infer<typeof PendingRequestSchema>;

export const ListRequestsResponseSchema = z.object({
  items: z.array(PendingRequestSchema),
  nextCursor: z.string().nullable(),
});
export type ListRequestsResponse = z.infer<typeof ListRequestsResponseSchema>;

export const DecideRequestSchema = z.object({
  id: z.string().min(1).max(128),
  decision: z.enum(['approve', 'deny']),
});
export type DecideRequest = z.infer<typeof DecideRequestSchema>;

export const DecideRequestResponseSchema = z.object({
  id: z.string(),
  status: z.enum(['approved', 'denied']),
});
export type DecideRequestResponse = z.infer<typeof DecideRequestResponseSchema>;
