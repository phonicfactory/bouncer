/**
 * Optional custom DID resolver interface for local test harnesses or custom PLC endpoints.
 */
export interface DidResolver {
  /** The `#atproto` signing key as a `did:key`, or null if unavailable. */
  signingKey(did: string, opts?: { fresh?: boolean }): Promise<string | null>;
}
