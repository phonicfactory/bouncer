import type { DevicePlatform, PushPayload } from '@bbthorson/bouncer-shared';

export interface PushMessage {
  to: {
    deviceId: string;
    platform: DevicePlatform;
    pushToken: string;
  };
  delivery: 'background' | 'alert';
  notification?: {
    title: string;
    body: string;
  };
  data: PushPayload;
  collapseKey?: string;
}

export interface PushSendResult {
  invalidTokens: string[];
}

export interface PushProvider {
  send(messages: readonly PushMessage[]): Promise<PushSendResult>;
}
