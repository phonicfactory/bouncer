import { D1ReplayGuard } from '@phonicfactory/atproto-cf-auth/service-auth';
import { BOUNCER_SERVICE_ID, createApp } from './app';
import { createServiceAuthVerifier, parseAllowedCallerDids, parseGrants } from './auth/service-auth';
import { D1Store } from './d1-store';
import { createPushDispatcher } from './push/dispatcher';
import { ExpoPushProvider } from './push/expo';
import { NoopPushProvider } from './push/noop';
import { createWebhookDispatcher } from './webhook/dispatcher';

export interface Env {
  DB: D1Database;
  PUBLIC_BASE_URL: string;
  BROKER_DID: string;
  /** Comma-separated app DIDs permitted on the app-to-service plane. Empty = fail closed. */
  ALLOWED_CALLER_DIDS?: string;
  /** JSON map of `{ "<appDid>": "<namespace>" }` for cross-owner `did_lists` writes. */
  NAMESPACE_WRITERS?: string;
  /** JSON map of `{ "<appDid>": "<space type prefix>" }` for policies on spaces of that type in anyone's account. */
  SPACE_POLICY_WRITERS?: string;
  PUSH_PROVIDER?: string;
  EXPO_PUSH_ACCESS_TOKEN?: string;
  EXPO_PUSH_ENDPOINT?: string;
  /** Local dev only: trust `x-dev-did`. Never set in production. */
  DEV_AUTH?: string;
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext) {
    const store = new D1Store(env.DB);
    const provider =
      env.PUSH_PROVIDER === 'noop'
        ? new NoopPushProvider()
        : new ExpoPushProvider({
            accessToken: env.EXPO_PUSH_ACCESS_TOKEN,
            endpoint: env.EXPO_PUSH_ENDPOINT,
          });
    const dispatcher = createPushDispatcher(store, provider);
    const webhookDispatcher = createWebhookDispatcher(store);
    const verify = createServiceAuthVerifier({
      audience: env.BROKER_DID,
      serviceId: BOUNCER_SERVICE_ID,
      replay: new D1ReplayGuard(env.DB, { createTable: false }),
    });
    const app = createApp({
      store,
      allowedCallerDids: parseAllowedCallerDids(env.ALLOWED_CALLER_DIDS),
      namespaceWriters: parseGrants(env.NAMESPACE_WRITERS),
      spacePolicyWriters: parseGrants(env.SPACE_POLICY_WRITERS),
      notify: dispatcher.notify,
      pushChange: dispatcher.pushChange,
      webhookDispatcher,
      publicBaseUrl: env.PUBLIC_BASE_URL,
      brokerDid: env.BROKER_DID,
      verifyCaller: async (r, lxm) => {
        if (env.DEV_AUTH === 'true') return r.headers.get('x-dev-did');
        const result = await verify(r.headers.get('authorization'), lxm);
        return result.ok ? result.did : null;
      },
    });
    return app.fetch(req, env, ctx);
  },

  async scheduled(_event: ScheduledController, env: Env) {
    const now = Date.now();
    const store = new D1Store(env.DB);
    await Promise.all([
      new D1ReplayGuard(env.DB, { createTable: false }).sweep(),
      store.sweepRevocations(now),
      store.sweepExpiredWebhooks(now),
    ]);
  },
} satisfies ExportedHandler<Env>;
