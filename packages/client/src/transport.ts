import { z } from 'zod';

export interface BouncerRequestInit {
  method: 'GET' | 'POST';
  params?: Record<string, string>;
  body?: unknown;
}

export type BouncerTransport = (lxm: string, init: BouncerRequestInit) => Promise<Response>;

/** Minimal structural type matching an ATProto OAuth Agent. */
export interface AccountAgent {
  fetchHandler: (path: `/${string}`, init?: RequestInit) => Promise<Response>;
}

const XrpcErrorSchema = z.object({
  error: z.string().optional(),
  message: z.string().optional(),
});

const ServiceAuthResponseSchema = z.object({
  token: z.string(),
});

export class BouncerError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'BouncerError';
  }
}

export function buildXrpcPath(lxm: string, params?: Record<string, string>): `/${string}` {
  const qs = params && Object.keys(params).length > 0 ? `?${new URLSearchParams(params).toString()}` : '';
  return `/xrpc/${lxm}${qs}`;
}

export function parseXrpcError(body: unknown, fallbackCode: string, fallbackMessage: string): { code: string; message: string } {
  const parsed = XrpcErrorSchema.safeParse(body);
  return {
    code: parsed.data?.error ?? fallbackCode,
    message: parsed.data?.message ?? fallbackMessage,
  };
}

/**
 * 1-hop transport via the user's PDS `atproto-proxy` header.
 * The PDS verifies OAuth `rpc:` scope, mints the service-auth JWT, and forwards
 * `/xrpc/<lxm>` directly to `<bouncerDid>#bouncer`.
 */
export function createProxyBouncerTransport(agent: AccountAgent, bouncerServiceRef: string): BouncerTransport {
  return (lxm, init) => {
    const headers: Record<string, string> = {
      'atproto-proxy': bouncerServiceRef,
      ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
    };
    return agent.fetchHandler(buildXrpcPath(lxm, init.params), {
      method: init.method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });
  };
}

/**
 * 2-hop direct transport via `com.atproto.server.getServiceAuth`.
 * Useful when bearer tokens (e.g., invites) should never traverse PDS proxy logs.
 */
export function createDirectBouncerTransport(
  agent: AccountAgent,
  bouncerUrl: string,
  bouncerServiceRef: string,
  fetchFn: typeof globalThis.fetch = globalThis.fetch,
): BouncerTransport {
  const base = bouncerUrl.replace(/\/+$/, '');
  return async (lxm, init) => {
    const authRes = await agent.fetchHandler(
      buildXrpcPath('com.atproto.server.getServiceAuth', { aud: bouncerServiceRef, lxm }),
      { method: 'GET' },
    );
    const authBody: unknown = await authRes.json().catch(() => undefined);
    if (!authRes.ok) {
      const err = parseXrpcError(authBody, 'ServiceAuthError', 'failed to get service auth token');
      throw new BouncerError(authRes.status, err.code, err.message);
    }
    const { token } = ServiceAuthResponseSchema.parse(authBody);
    const headers: Record<string, string> = {
      authorization: `Bearer ${token}`,
      ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
    };
    return fetchFn(`${base}${buildXrpcPath(lxm, init.params)}`, {
      method: init.method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });
  };
}

export interface ServiceAuthTransportOptions {
  baseUrl: string;
  /** Returns a signed ES256/ES256K service-auth JWT scoped to `lxm`. */
  getToken: (lxm: string) => Promise<string>;
  fetchImpl?: typeof globalThis.fetch;
}

/**
 * Server / Worker transport using an app's DID-signed `service-auth` hook
 * (e.g., `@phonicfactory/atproto-cf-auth/service-auth`).
 */
export function createServiceAuthBouncerTransport(opts: ServiceAuthTransportOptions): BouncerTransport {
  const base = opts.baseUrl.replace(/\/+$/, '');
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  return async (lxm, init) => {
    const token = await opts.getToken(lxm);
    const headers: Record<string, string> = {
      authorization: `Bearer ${token}`,
      ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}),
    };
    return fetchFn(`${base}${buildXrpcPath(lxm, init.params)}`, {
      method: init.method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });
  };
}
