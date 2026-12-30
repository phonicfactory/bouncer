# Bouncer

Zero-PII AT Protocol **access policy, namespaced DID lists, and space vitality broker**.

Bouncer is a neutral, shared infrastructure service in the Phonic Factory stack. It stores **only** DIDs, opaque Space refs, namespaced list keys, hashed tokens, and content-free vitality pings (`{ spaceRef, rev }`)—never contact names, phone numbers, audio, or message content.

## Layout

- `packages/shared` (`@phonicfactory/bouncer-shared`) — Centralized `com.phonicfactory.bouncer.*` NSIDs, Zod schemas, and pure `evaluateSpacePolicy`.
- `packages/client` (`@phonicfactory/bouncer-client`) — Typed XRPC client with `atproto-proxy`, direct `getServiceAuth`, and server-side `service-auth` transports.
- `apps/broker` (`@bouncer/broker`) — Cloudflare Worker + D1 adapter implementing dual auth planes, namespace-isolated `did_lists`, composable `pair`/`list`/`allowlist` Space policies, mobile push watches, and content-free HTTPS webhook fan-out.

## Auth Planes

1. **User / PDS plane** — Protocol-verified DID via `@phonicfactory/atproto-cf-auth/service-auth` (no static allowlist).
   - Used for PDS `com.atproto.managedspace.checkAccess` (`iss === spaceAuthority`), owner policy management, device watches, invites, and owner-scoped `did_lists` writes.
2. **App-to-service plane** — Static DID allowlist (`ALLOWED_CALLER_DIDS`, **fail-closed** when empty or unset).
   - Used for `registerWebhookWatch`, `unregisterWebhookWatch`, `listWebhookWatches`, `checkListMembership`, and cross-app `syncList` / `deleteList` (restricted strictly to each app DID's assigned namespace in `NAMESPACE_WRITERS`).

## Namespaced DID Lists

Lists use `<namespace>:<name>` keys (e.g., `kinship:support`, `voxpop:vip-callers`, `bardcast:patrons`, `dialer:bypass-dnd`).

- Each app DID in `NAMESPACE_WRITERS` can write only within its own `<namespace>:*` prefix.
- Space policies (`kind: "list"`) and `checkListMembership` can reference any list keys belonging to the owner (for example, a Vox Pop or Dialer policy read-only referencing `kinship:support`).

## Development

```bash
npm install
npm run build
npm run typecheck
npm test
```

## Configuration

`PUBLIC_BASE_URL` and `BROKER_DID` are runtime environment variables in `apps/broker/wrangler.jsonc`, so Bouncer can deploy initially on `*.workers.dev` and move behind a custom subdomain later with zero code changes.
