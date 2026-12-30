import { z } from 'zod';
import { DidSchema, SpaceRefSchema } from './space-ref';
import { DeviceIdSchema } from './watch';

export const DevicePlatformSchema = z.enum(['android', 'ios']);
export type DevicePlatform = z.infer<typeof DevicePlatformSchema>;

export const PushTokenSchema = z.string().min(1).max(512);

export const RegisterDeviceSchema = z.object({
  deviceId: DeviceIdSchema,
  platform: DevicePlatformSchema,
  pushToken: PushTokenSchema,
});
export type RegisterDevice = z.infer<typeof RegisterDeviceSchema>;

export const RegisterDeviceResponseSchema = z.object({
  registered: z.literal(true),
});
export type RegisterDeviceResponse = z.infer<typeof RegisterDeviceResponseSchema>;

export const UnregisterDeviceSchema = z.object({
  deviceId: DeviceIdSchema,
});
export type UnregisterDevice = z.infer<typeof UnregisterDeviceSchema>;

export const UnregisterDeviceResponseSchema = z.object({
  unregistered: z.literal(true),
});
export type UnregisterDeviceResponse = z.infer<typeof UnregisterDeviceResponseSchema>;

export const PushDeviceSchema = z.object({
  did: DidSchema,
  deviceId: DeviceIdSchema,
  platform: DevicePlatformSchema,
  pushToken: PushTokenSchema,
  updatedAt: z.number().int().nonnegative(),
});
export type PushDevice = z.infer<typeof PushDeviceSchema>;

export const PushPayloadSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('change'),
    spaceRef: SpaceRefSchema,
  }),
  z.object({
    kind: z.literal('redeemed'),
    requesterDid: DidSchema,
    bundleId: z.string().min(1).max(64),
  }),
  z.object({
    kind: z.literal('pending'),
    requesterDid: DidSchema,
    bundleId: z.string().min(1).max(64),
  }),
]);
export type PushPayload = z.infer<typeof PushPayloadSchema>;
