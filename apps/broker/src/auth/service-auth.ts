import {
  MemoryReplayGuard,
  resetDidKeyCache,
  seedDidKeyCache,
  verifyServiceAuth,
  type AuthStore,
  type ReplayGuard,
  type ServiceAuthFailure,
} from '@phonicfactory/atproto-cf-auth/service-auth';
import type { DidResolver } from './did-resolver';

/**
 * Thin Bouncer adapter over `@phonicfactory/atproto-cf-auth/service-auth`.
 *
 * Imports strictly from the `/service-auth` subpath so OAuth dependencies
 * stay out of the Worker bundle.
 */
export const MAX_TOKEN_LIFETIME_S = 60 * 60;

export { MemoryReplayGuard, resetDidKeyCache, seedDidKeyCache };
export type { ReplayGuard };

export type AuthFailure = 'missing' | ServiceAuthFailure;
export type AuthResult = { ok: true; did: string } | { ok: false; reason: AuthFailure };

export interface ServiceAuthOptions {
  /** Bouncer's own DID, e.g. `did:web:bouncer.example.workers.dev`. */
  audience: string;
  /** Service id in Bouncer's DID document; `${audience}#${serviceId}` is also accepted as `aud`. */
  serviceId: string;
  replay: ReplayGuard;
  store?: AuthStore;
  resolver?: DidResolver;
  fetchImpl?: typeof fetch;
  plcDirectoryUrl?: string;
  maxLifetimeSec?: number;
  now?: () => number;
}

export function createServiceAuthVerifier(opts: ServiceAuthOptions) {
  const expectedAudience = opts.audience
    ? ([opts.audience, `${opts.audience}#${opts.serviceId}`] as const)
    : undefined;
  const maxLifetimeSec = opts.maxLifetimeSec ?? MAX_TOKEN_LIFETIME_S;
  const resolveDidKey = opts.resolver
    ? (iss: string) => opts.resolver!.signingKey(iss)
    : undefined;

  return async function verify(authorization: string | undefined | null, lxm: string): Promise<AuthResult> {
    if (!authorization?.startsWith('Bearer ')) return { ok: false, reason: 'missing' };
    const token = authorization.slice(7).trim();

    const result = await verifyServiceAuth(token, {
      expectedAudience,
      expectedLxm: lxm,
      replayGuard: opts.replay,
      requireJti: true,
      maxLifetimeSec,
      ...(opts.store !== undefined ? { store: opts.store } : {}),
      ...(resolveDidKey !== undefined ? { resolveDidKey } : {}),
      ...(opts.fetchImpl !== undefined ? { fetchImpl: opts.fetchImpl } : {}),
      ...(opts.plcDirectoryUrl !== undefined ? { plcDirectoryUrl: opts.plcDirectoryUrl } : {}),
      ...(opts.now !== undefined ? { nowSec: Math.floor(opts.now() / 1000) } : {}),
    });

    if (!result.ok) return result;
    return { ok: true, did: result.iss };
  };
}

/** Parses comma-separated DID allowlist env var. Empty/unset yields empty set (fail closed). */
export function parseAllowedCallerDids(raw: string | undefined): ReadonlySet<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0),
  );
}

/** Parses JSON map of `{ "<appDid>": "<grant>" }`: a list namespace, or a space type prefix. Invalid/empty yields empty map (fail closed). */
export function parseGrants(raw: string | undefined): ReadonlyMap<string, string> {
  if (!raw) return new Map();
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return new Map();
    const map = new Map<string, string>();
    for (const [did, grant] of Object.entries(parsed)) {
      if (typeof grant === 'string' && did.trim().length > 0 && grant.trim().length > 0) {
        map.set(did.trim(), grant.trim());
      }
    }
    return map;
  } catch {
    return new Map();
  }
}
