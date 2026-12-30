import type { BouncerStore } from '../store';
import type { PushMessage, PushProvider } from './provider';

export type IssuerNotifier = (
  issuerDid: string,
  event: { kind: 'redeemed' | 'pending'; requesterDid: string; bundleId: string },
) => Promise<void>;

export type ChangePusher = (target: { recipientDid: string; deviceId: string; spaceRef: string }) => Promise<void>;

const ALERT_COPY = {
  redeemed: { title: 'Invite accepted', body: 'Someone opened your invite.' },
  pending: { title: 'Access request', body: 'Someone asked to connect.' },
} as const;

export interface PushDispatcher {
  notify: IssuerNotifier;
  pushChange: ChangePusher;
}

export function createPushDispatcher(store: BouncerStore, provider: PushProvider): PushDispatcher {
  const sendAndPrune = async (messages: readonly PushMessage[]) => {
    if (messages.length === 0) return;
    const { invalidTokens } = await provider.send(messages);
    if (invalidTokens.length > 0) await store.deleteDevicesByToken(invalidTokens);
  };

  return {
    async pushChange({ recipientDid, deviceId, spaceRef }) {
      const device = await store.getDevice(recipientDid, deviceId);
      if (!device) return;
      await sendAndPrune([
        {
          to: { deviceId: device.deviceId, platform: device.platform, pushToken: device.pushToken },
          delivery: 'background',
          data: { kind: 'change', spaceRef },
          collapseKey: spaceRef,
        },
      ]);
    },

    async notify(issuerDid, event) {
      const devices = await store.listDevices(issuerDid);
      if (devices.length === 0) return;
      const notification = ALERT_COPY[event.kind];
      await sendAndPrune(
        devices.map((device) => ({
          to: { deviceId: device.deviceId, platform: device.platform, pushToken: device.pushToken },
          delivery: 'alert',
          notification,
          data: event,
        })),
      );
    },
  };
}
