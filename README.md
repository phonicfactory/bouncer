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

## Space policies

A space that names Bouncer as its managing app (`<BROKER_DID>#bouncer`) is opened by its policy: `pair`, `list` or `allowlist`. Everyone a policy matches may read, and `allowWrite` says whether they may all write too.

When the people who write aren't the people who read, give an `allowlist` policy `writerDids`. Then `dids` is only who reads, and someone in `writerDids` alone can write without reading:

```json
{ "kind": "allowlist", "spaceRef": "at:space/…", "dids": ["did:web:app.example"], "writerDids": ["did:plc:player"] }
```

A policy is set by the space's authority. An app in `SPACE_POLICY_WRITERS` may also set and delete policies in anyone's account, but only for spaces whose type is under the prefix it was given (Bardcast: `app.bardcast.space`). Unset means no app may.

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

`PUBLIC_BASE_URL` and `BROKER_DID` are runtime environment variables in `apps/broker/wrangler.jsonc`, currently `https://bouncer.phonicfactory.com`. The address is also Bouncer's identity (`did:web`), and apps store it in their spaces, so changing it means updating every caller.
