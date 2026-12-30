import {
  type AckChanges,
  AckChangesResponseSchema,
  type AllowlistPage,
  AllowlistPageSchema,
  BOUNCER_METHOD,
  type CheckListMembership,
  type CheckListMembershipResponse,
  CheckListMembershipResponseSchema,
  type CreateInvite,
  type CreateInviteResponse,
  CreateInviteResponseSchema,
  type DecideRequest,
  DecideRequestResponseSchema,
  type DeleteList,
  type DeleteListResponse,
  DeleteListResponseSchema,
  DeleteSpacePolicyResponseSchema,
  type DevicePlatform,
  type ListDidListsQuery,
  type ListDidListsResponse,
  ListDidListsResponseSchema,
  ListChangesResponseSchema,
  ListRequestsResponseSchema,
  ListSpacePoliciesResponseSchema,
  type ListWebhookWatchesResponse,
  ListWebhookWatchesResponseSchema,
  type PendingRequest,
  type PutSpacePolicy,
  PutSpacePolicyResponseSchema,
  type RedeemInvite,
  type RedeemInviteResponse,
  RedeemInviteResponseSchema,
  RegisterDeviceResponseSchema,
  type RegisterWebhookWatch,
  type RegisterWebhookWatchResponse,
  RegisterWebhookWatchResponseSchema,
  RevokeResponseSchema,
  type SpaceChange,
  type StoredSpacePolicy,
  type SyncList,
  type SyncListResponse,
  SyncListResponseSchema,
  UnregisterDeviceResponseSchema,
  type UnregisterWebhookWatch,
  type UnregisterWebhookWatchResponse,
  UnregisterWebhookWatchResponseSchema,
  UnwatchSpacesResponseSchema,
  type WatchSpacesResponse,
  WatchSpacesResponseSchema,
} from '@phonicfactory/bouncer-shared';
import type { z } from 'zod';
import { BouncerError, type BouncerRequestInit, type BouncerTransport, parseXrpcError } from './transport';

export interface BouncerClientOptions {
  /** Default transport (typically 1-hop PDS proxy or server service-auth). */
  transport: BouncerTransport;
  /** Optional direct transport for invite bearer-token calls (`createInvite`, `redeemInvite`). */
  directTransport?: BouncerTransport;
}

export class BouncerClient {
  private readonly transport: BouncerTransport;
  private readonly directTransport: BouncerTransport;

  constructor(opts: BouncerClientOptions) {
    this.transport = opts.transport;
    this.directTransport = opts.directTransport ?? opts.transport;
  }

  private async call<T>(
    transport: BouncerTransport,
    lxm: string,
    init: BouncerRequestInit,
    schema: z.ZodType<T>,
  ): Promise<T> {
    const res = await transport(lxm, init);
    const body: unknown = await res.json().catch(() => undefined);
    if (!res.ok) {
      const err = parseXrpcError(body, 'BouncerError', `HTTP ${res.status}`);
      throw new BouncerError(res.status, err.code, err.message);
    }
    return schema.parse(body);
  }

  // --- Invites & explicit allowlist ---

  createInvite(input: CreateInvite): Promise<CreateInviteResponse> {
    return this.call(this.directTransport, BOUNCER_METHOD.createInvite, { method: 'POST', body: input }, CreateInviteResponseSchema);
  }

  redeemInvite(input: RedeemInvite): Promise<RedeemInviteResponse> {
    return this.call(this.directTransport, BOUNCER_METHOD.redeemInvite, { method: 'POST', body: input }, RedeemInviteResponseSchema);
  }

  listRequests(): Promise<{ items: PendingRequest[]; nextCursor: string | null }> {
    return this.call(this.transport, BOUNCER_METHOD.listRequests, { method: 'GET' }, ListRequestsResponseSchema);
  }

  decideRequest(input: DecideRequest): Promise<{ id: string; status: 'approved' | 'denied' }> {
    return this.call(this.transport, BOUNCER_METHOD.decideRequest, { method: 'POST', body: input }, DecideRequestResponseSchema);
  }

  revoke(input: { did: string; spaceRefs: string[] }): Promise<{ revoked: string[] }> {
    return this.call(this.transport, BOUNCER_METHOD.revoke, { method: 'POST', body: input }, RevokeResponseSchema);
  }

  listAllowlist(query: { space?: string; did?: string; limit?: number; cursor?: string } = {}): Promise<AllowlistPage> {
    const params: Record<string, string> = {};
    if (query.space) params.space = query.space;
    if (query.did) params.did = query.did;
    if (query.limit !== undefined) params.limit = String(query.limit);
    if (query.cursor) params.cursor = query.cursor;
    return this.call(this.transport, BOUNCER_METHOD.listAllowlist, { method: 'GET', params }, AllowlistPageSchema);
  }

  // --- Device watches & push registration ---

  watchSpaces(input: { deviceId: string; spaceRefs: string[] }): Promise<WatchSpacesResponse> {
    return this.call(this.transport, BOUNCER_METHOD.watchSpaces, { method: 'POST', body: input }, WatchSpacesResponseSchema);
  }

  unwatchSpaces(input: { deviceId: string; spaceRefs: string[] }): Promise<{ unwatched: string[] }> {
    return this.call(this.transport, BOUNCER_METHOD.unwatchSpaces, { method: 'POST', body: input }, UnwatchSpacesResponseSchema);
  }

  listChanges(deviceId: string): Promise<{ items: SpaceChange[] }> {
    return this.call(this.transport, BOUNCER_METHOD.listChanges, { method: 'GET', params: { deviceId } }, ListChangesResponseSchema);
  }

  ackChanges(input: AckChanges): Promise<{ acked: number }> {
    return this.call(this.transport, BOUNCER_METHOD.ackChanges, { method: 'POST', body: input }, AckChangesResponseSchema);
  }

  registerDevice(input: { deviceId: string; platform: DevicePlatform; pushToken: string }): Promise<{ registered: true }> {
    return this.call(this.transport, BOUNCER_METHOD.registerDevice, { method: 'POST', body: input }, RegisterDeviceResponseSchema);
  }

  unregisterDevice(input: { deviceId: string }): Promise<{ unregistered: true }> {
    return this.call(this.transport, BOUNCER_METHOD.unregisterDevice, { method: 'POST', body: input }, UnregisterDeviceResponseSchema);
  }

  // --- Server webhook watches ---

  registerWebhookWatch(input: RegisterWebhookWatch): Promise<RegisterWebhookWatchResponse> {
    return this.call(this.transport, BOUNCER_METHOD.registerWebhookWatch, { method: 'POST', body: input }, RegisterWebhookWatchResponseSchema);
  }

  unregisterWebhookWatch(input: UnregisterWebhookWatch): Promise<UnregisterWebhookWatchResponse> {
    return this.call(this.transport, BOUNCER_METHOD.unregisterWebhookWatch, { method: 'POST', body: input }, UnregisterWebhookWatchResponseSchema);
  }

  listWebhookWatches(): Promise<ListWebhookWatchesResponse> {
    return this.call(this.transport, BOUNCER_METHOD.listWebhookWatches, { method: 'GET' }, ListWebhookWatchesResponseSchema);
  }

  // --- Space access policies ---

  putSpacePolicy(input: PutSpacePolicy): Promise<{ policy: StoredSpacePolicy }> {
    return this.call(this.transport, BOUNCER_METHOD.putSpacePolicy, { method: 'POST', body: input }, PutSpacePolicyResponseSchema);
  }

  deleteSpacePolicy(input: { spaceRef: string }): Promise<{ deleted: boolean }> {
    return this.call(this.transport, BOUNCER_METHOD.deleteSpacePolicy, { method: 'POST', body: input }, DeleteSpacePolicyResponseSchema);
  }

  listSpacePolicies(): Promise<{ items: StoredSpacePolicy[] }> {
    return this.call(this.transport, BOUNCER_METHOD.listSpacePolicies, { method: 'GET' }, ListSpacePoliciesResponseSchema);
  }

  // --- Namespaced DID lists ---

  syncList(input: SyncList): Promise<SyncListResponse> {
    return this.call(this.transport, BOUNCER_METHOD.syncList, { method: 'POST', body: input }, SyncListResponseSchema);
  }

  deleteList(input: DeleteList): Promise<DeleteListResponse> {
    return this.call(this.transport, BOUNCER_METHOD.deleteList, { method: 'POST', body: input }, DeleteListResponseSchema);
  }

  listDidLists(query: ListDidListsQuery = {}): Promise<ListDidListsResponse> {
    const params: Record<string, string> = {};
    if (query.ownerDid) params.ownerDid = query.ownerDid;
    if (query.namespace) params.namespace = query.namespace;
    return this.call(this.transport, BOUNCER_METHOD.listDidLists, { method: 'GET', params }, ListDidListsResponseSchema);
  }

  checkListMembership(input: CheckListMembership): Promise<CheckListMembershipResponse> {
    return this.call(this.transport, BOUNCER_METHOD.checkListMembership, { method: 'POST', body: input }, CheckListMembershipResponseSchema);
  }
}
