import { z } from 'zod';
import { DidSchema, SpaceRefSchema } from './space-ref';

/**
 * Space watches: both mobile device push watches and server HTTPS webhook watches.
 * All notifications are strictly content-free (`{ spaceRef, rev }` for webhooks,
 * `{ kind: 'change', spaceRef }` for background pushes).
 */
export const DeviceIdSchema = z.uuid();

export const MAX_WATCHES_PER_DEVICE = 512;
export const MAX_CHANGES = 100;

export const CreateWatchesSchema = z.object({
  deviceId: DeviceIdSchema,
  spaceRefs: z
    .array(SpaceRefSchema)
    .min(1)
    .max(32)
    .transform((r) => [...new Set(r)]),
});
export type CreateWatches = z.infer<typeof CreateWatchesSchema>;

export const WatchSpacesResponseSchema = z.object({
  endpoint: z.string().url(),
  items: z.array(z.object({ spaceRef: SpaceRefSchema, token: z.string() })),
});
export type WatchSpacesResponse = z.infer<typeof WatchSpacesResponseSchema>;

export const UnwatchSpacesSchema = z.object({
  deviceId: DeviceIdSchema,
  spaceRefs: z
    .array(SpaceRefSchema)
    .min(1)
    .max(32)
    .transform((r) => [...new Set(r)]),
});
export type UnwatchSpaces = z.infer<typeof UnwatchSpacesSchema>;

export const UnwatchSpacesResponseSchema = z.object({
  unwatched: z.array(SpaceRefSchema),
});
export type UnwatchSpacesResponse = z.infer<typeof UnwatchSpacesResponseSchema>;

export const SpaceChangeSchema = z.object({
  spaceRef: SpaceRefSchema,
  changedAt: z.number().int(),
});
export type SpaceChange = z.infer<typeof SpaceChangeSchema>;

export const ListChangesResponseSchema = z.object({
  items: z.array(SpaceChangeSchema),
});
export type ListChangesResponse = z.infer<typeof ListChangesResponseSchema>;

export const AckChangesSchema = z.object({
  deviceId: DeviceIdSchema,
  changes: z.array(SpaceChangeSchema).min(1).max(MAX_CHANGES),
});
export type AckChanges = z.infer<typeof AckChangesSchema>;

export const AckChangesResponseSchema = z.object({
  acked: z.number().int().nonnegative(),
});
export type AckChangesResponse = z.infer<typeof AckChangesResponseSchema>;

// --- Server webhook watches (app-to-service plane) ---

export const MAX_WEBHOOK_WATCHES_PER_CALLER = 2048;
export const DEFAULT_WEBHOOK_TTL_MS = 30 * 86_400_000;
export const MAX_WEBHOOK_TTL_MS = 90 * 86_400_000;
export const DEFAULT_WEBHOOK_TTL_S = DEFAULT_WEBHOOK_TTL_MS / 1000;
export const MAX_WEBHOOK_TTL_S = MAX_WEBHOOK_TTL_MS / 1000;

export const WebhookUrlSchema = z
  .string()
  .max(2048)
  .url()
  .refine((u) => {
    try {
      return new URL(u).protocol === 'https:';
    } catch {
      return false;
    }
  }, 'webhook callbackUrl must use https://');
export type WebhookUrl = z.infer<typeof WebhookUrlSchema>;

export const RegisterWebhookWatchSchema = z.object({
  callbackUrl: WebhookUrlSchema,
  spaceRefs: z
    .array(SpaceRefSchema)
    .min(1)
    .max(32)
    .transform((r) => [...new Set(r)]),
  ttlSeconds: z.number().int().min(60).max(MAX_WEBHOOK_TTL_S).optional(),
});
export type RegisterWebhookWatch = z.infer<typeof RegisterWebhookWatchSchema>;

export const RegisterWebhookWatchResponseSchema = z.object({
  endpoint: z.string().url(),
  expiresAt: z.number().int().nonnegative(),
  items: z.array(z.object({ spaceRef: SpaceRefSchema, token: z.string() })),
});
export type RegisterWebhookWatchResponse = z.infer<typeof RegisterWebhookWatchResponseSchema>;

export const UnregisterWebhookWatchSchema = z.object({
  callbackUrl: WebhookUrlSchema,
  spaceRefs: z
    .array(SpaceRefSchema)
    .min(1)
    .max(32)
    .transform((r) => [...new Set(r)]),
});
export type UnregisterWebhookWatch = z.infer<typeof UnregisterWebhookWatchSchema>;

export const UnregisterWebhookWatchResponseSchema = z.object({
  unwatched: z.array(SpaceRefSchema),
});
export type UnregisterWebhookWatchResponse = z.infer<typeof UnregisterWebhookWatchResponseSchema>;

export const WebhookWatchSummarySchema = z.object({
  callerDid: DidSchema,
  callbackUrl: WebhookUrlSchema,
  spaceRef: SpaceRefSchema,
  expiresAt: z.number().int().nonnegative(),
  failureCount: z.number().int().nonnegative(),
  nextRetryAt: z.number().int().nonnegative().nullable(),
  lastError: z.string().nullable(),
});
export type WebhookWatchSummary = z.infer<typeof WebhookWatchSummarySchema>;

export const ListWebhookWatchesResponseSchema = z.object({
  items: z.array(WebhookWatchSummarySchema),
});
export type ListWebhookWatchesResponse = z.infer<typeof ListWebhookWatchesResponseSchema>;

/** Strictly content-free webhook payload delivered on `notifySpaceUpdate`. */
export const WebhookEventPayloadSchema = z
  .object({
    spaceRef: SpaceRefSchema,
    rev: z.string().max(256).nullable(),
  })
  .strict();
export type WebhookEventPayload = z.infer<typeof WebhookEventPayloadSchema>;
