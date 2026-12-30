-- Bouncer state — strictly zero-PII and content-free.
-- Holds only DIDs, opaque space refs, namespaced list keys, hashed tokens,
-- encrypted vCard ciphertext (deleted on first read), and webhook metadata.

CREATE TABLE invites (
  token_hash         TEXT PRIMARY KEY,
  issuer_did         TEXT NOT NULL,
  bundle_id          TEXT NOT NULL,
  space_refs         TEXT NOT NULL,
  max_uses           INTEGER NOT NULL,
  uses               INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL DEFAULT 0,
  expires_at         INTEGER NOT NULL,
  approval_mode      TEXT NOT NULL CHECK (approval_mode IN ('auto', 'manual')),
  allow_vcf_fallback INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX invites_issuer ON invites (issuer_did);

CREATE TABLE sealed_vcfs (
  token_hash TEXT PRIMARY KEY REFERENCES invites (token_hash) ON DELETE CASCADE,
  iv         TEXT NOT NULL,
  ciphertext TEXT NOT NULL
);

CREATE TABLE allowlist (
  issuer_did  TEXT NOT NULL,
  space_ref   TEXT NOT NULL,
  allowed_did TEXT NOT NULL,
  granted_at  INTEGER NOT NULL,
  PRIMARY KEY (issuer_did, space_ref, allowed_did)
);
CREATE INDEX allowlist_by_allowed ON allowlist (issuer_did, allowed_did, space_ref);

CREATE TABLE pending_requests (
  id            TEXT PRIMARY KEY,
  issuer_did    TEXT NOT NULL,
  requester_did TEXT NOT NULL,
  bundle_id     TEXT NOT NULL,
  space_refs    TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied'))
);
CREATE INDEX pending_by_issuer ON pending_requests (issuer_did, status);

CREATE TABLE revocations (
  issuer_did  TEXT NOT NULL,
  space_ref   TEXT NOT NULL,
  revoked_did TEXT NOT NULL,
  revoked_at  INTEGER NOT NULL,
  PRIMARY KEY (issuer_did, space_ref, revoked_did)
);
CREATE INDEX revocations_revoked_at ON revocations (revoked_at);

CREATE TABLE seen_tokens (
  id         TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL  -- seconds epoch
);
CREATE INDEX seen_tokens_expiry ON seen_tokens (expires_at);

CREATE TABLE push_devices (
  did        TEXT NOT NULL,
  device_id  TEXT NOT NULL,
  platform   TEXT NOT NULL CHECK (platform IN ('android', 'ios')),
  push_token TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (did, device_id)
);
CREATE INDEX push_devices_by_token ON push_devices (push_token);

CREATE TABLE space_watches (
  token_hash    TEXT PRIMARY KEY,
  space_ref     TEXT NOT NULL,
  recipient_did TEXT NOT NULL,
  device_id     TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  changed_at    INTEGER,
  UNIQUE (recipient_did, device_id, space_ref)
);

-- Owner-scoped, namespaced DID lists (e.g. kinship:support, voxpop:vip-callers).
CREATE TABLE did_lists (
  owner_did  TEXT NOT NULL,
  list_key   TEXT NOT NULL,
  member_did TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (owner_did, list_key, member_did)
);
CREATE INDEX did_lists_by_member ON did_lists (owner_did, member_did, list_key);

-- Composable Space access policies: pair, list (multi-list JSON array), or flat allowlist (JSON array).
CREATE TABLE space_policies (
  owner_did      TEXT NOT NULL,
  space_ref      TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('pair', 'list', 'allowlist')),
  peer_did       TEXT,
  list_keys      TEXT,  -- JSON string[] when kind = 'list'
  allowlist_dids TEXT,  -- JSON string[] when kind = 'allowlist'
  allow_write    INTEGER NOT NULL DEFAULT 0,
  updated_at     INTEGER NOT NULL,
  PRIMARY KEY (owner_did, space_ref)
);
CREATE INDEX space_policies_owner_kind ON space_policies (owner_did, kind);

-- Content-free server webhook watches registered on the app-to-service plane.
CREATE TABLE webhook_watches (
  token_hash    TEXT PRIMARY KEY,
  caller_did    TEXT NOT NULL,
  callback_url  TEXT NOT NULL,
  space_ref     TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  failure_count INTEGER NOT NULL DEFAULT 0,
  next_retry_at INTEGER,
  last_error    TEXT,
  UNIQUE (caller_did, callback_url, space_ref)
);
CREATE INDEX webhook_watches_by_caller ON webhook_watches (caller_did);
CREATE INDEX webhook_watches_expiry ON webhook_watches (expires_at);
