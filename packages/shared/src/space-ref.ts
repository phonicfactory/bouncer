import { z } from 'zod';

/**
 * Neutral AT Protocol DID and SpaceRef parsers/schemas.
 * Space refs follow `at:space/<authority DID>/<space type NSID>/<skey>`.
 */
export const DidSchema = z.string().regex(/^did:[a-z]+:[a-zA-Z0-9._:%-]+$/, 'not a DID');
export type Did = z.infer<typeof DidSchema>;

export interface SpaceRef {
  authority: string;
  type: string;
  skey: string;
}

const DID_RE = /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/;
const NSID_RE = /^[a-zA-Z][a-zA-Z0-9-]*(\.[a-zA-Z0-9-]+)+$/;
const SKEY_RE = /^[a-zA-Z0-9._:~-]{1,512}$/;

export function parseSpaceRef(value: string): SpaceRef | null {
  if (!value.startsWith('at:space/')) return null;
  const [authority, type, skey, ...rest] = value.slice('at:space/'.length).split('/');
  if (!authority || !type || !skey || rest.length > 0) return null;
  if (!DID_RE.test(authority) || !NSID_RE.test(type) || !SKEY_RE.test(skey) || skey === '.' || skey === '..') {
    return null;
  }
  return { authority, type, skey };
}

export const formatSpaceRef = (ref: SpaceRef): string => `at:space/${ref.authority}/${ref.type}/${ref.skey}`;

export function isValidSpaceRef(value: string): boolean {
  return parseSpaceRef(value) !== null;
}

/** Any valid ATProto Space ref (`at:space/<did>/<nsid>/<skey>`). */
export const SpaceRefSchema = z.string().max(1024).refine(isValidSpaceRef, 'not a valid space ref');
