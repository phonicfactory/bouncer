import type { PushMessage, PushProvider, PushSendResult } from './provider';

export class NoopPushProvider implements PushProvider {
  async send(_messages: readonly PushMessage[]): Promise<PushSendResult> {
    return { invalidTokens: [] };
  }
}
