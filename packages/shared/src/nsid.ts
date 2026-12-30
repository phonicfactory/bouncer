/**
 * Centralized NSID registry for Bouncer.
 * Every XRPC method path and service-auth `lxm` claim originates here.
 */
export const BOUNCER_NS = 'com.phonicfactory.bouncer';

/** Service identifier advertised in `/.well-known/did.json` (`<did>#bouncer`). */
export const BOUNCER_SERVICE_ID = 'bouncer';

/** Protocol methods called by a space authority's PDS. */
export const ATPROTO_METHOD = {
  checkAccess: 'com.atproto.managedspace.checkAccess',
  confirmRegistration: 'com.atproto.space.confirmRegistration',
  notifySpaceUpdate: 'com.atproto.space.notifySpaceUpdate',
} as const;

/**
 * Bouncer XRPC methods (`/xrpc/<method>`), also used as the `lxm` claim of
 * service-auth tokens: a token minted for one method is refused by every other.
 */
export const BOUNCER_METHOD = {
  // Invites & explicit allowlist (user plane)
  createInvite: `${BOUNCER_NS}.createInvite`,
  redeemInvite: `${BOUNCER_NS}.redeemInvite`,
  listRequests: `${BOUNCER_NS}.listRequests`,
  decideRequest: `${BOUNCER_NS}.decideRequest`,
  revoke: `${BOUNCER_NS}.revoke`,
  listAllowlist: `${BOUNCER_NS}.listAllowlist`,

  // Device watches & push registration (user plane)
  watchSpaces: `${BOUNCER_NS}.watchSpaces`,
  unwatchSpaces: `${BOUNCER_NS}.unwatchSpaces`,
  listChanges: `${BOUNCER_NS}.listChanges`,
  ackChanges: `${BOUNCER_NS}.ackChanges`,
  registerDevice: `${BOUNCER_NS}.registerDevice`,
  unregisterDevice: `${BOUNCER_NS}.unregisterDevice`,

  // Server webhook watches (app-to-service plane, DID allowlist required)
  registerWebhookWatch: `${BOUNCER_NS}.registerWebhookWatch`,
  unregisterWebhookWatch: `${BOUNCER_NS}.unregisterWebhookWatch`,
  listWebhookWatches: `${BOUNCER_NS}.listWebhookWatches`,

  // Composable Space access policies (user plane)
  putSpacePolicy: `${BOUNCER_NS}.putSpacePolicy`,
  deleteSpacePolicy: `${BOUNCER_NS}.deleteSpacePolicy`,
  listSpacePolicies: `${BOUNCER_NS}.listSpacePolicies`,

  // Namespaced DID lists (owner user plane or namespace-scoped app allowlist)
  syncList: `${BOUNCER_NS}.syncList`,
  deleteList: `${BOUNCER_NS}.deleteList`,
  listDidLists: `${BOUNCER_NS}.listDidLists`,
  checkListMembership: `${BOUNCER_NS}.checkListMembership`,
} as const;

export type BouncerMethod = (typeof BOUNCER_METHOD)[keyof typeof BOUNCER_METHOD];
export type AtprotoMethod = (typeof ATPROTO_METHOD)[keyof typeof ATPROTO_METHOD];
