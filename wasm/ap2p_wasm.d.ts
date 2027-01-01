/* tslint:disable */
/* eslint-disable */
export function wasm_derive_mailbox_room_id(secret: WasmRoomSecret, cfg: WasmNamespaceConfig, bucket: string): string;
export function cidv1_verify_bytes(cid_bytes: Uint8Array, data: Uint8Array): boolean;
export function wasm_verify_bundle_identity(cfg: WasmNamespaceConfig, kx: Uint8Array, xw: Uint8Array, mk: Uint8Array, bundle_id_json: string): string | undefined;
export function wasm_verify_identity_assertion_with_revocations_json(cfg: WasmNamespaceConfig, room_id: string, peer_id: string, rk_b64url: string, assertion_json: string, now_unix_s: number | null | undefined, revocations: WasmRevocationStore): string | undefined;
export function wasm_mailbox_buckets_for_read_json(unix_epoch_s: number, mode: string, lookback_days: number): string;
export function decode_ap2f_frame(bytes: Uint8Array): string | undefined;
export function wasm_parse_invite_fragment(fragment: string, param?: string | null): WasmRoomSecret | undefined;
export function cidv1_raw_from_bytes(data: Uint8Array): Uint8Array;
export function wasm_encode_multi_invite_fragment(secret: WasmRoomSecret, endpoints_json: string, param?: string | null): string;
export function wasm_emoji64_json(): string;
export function wasm_xwing_public(seed: Uint8Array): Uint8Array;
export function wasm_sanitize_and_validate_sdp(sdp: string, allow_direct: boolean): string | undefined;
export function wasm_parse_multi_invite_fragment(fragment: string, param?: string | null): WasmInviteData | undefined;
export function wasm_derive_mailbox_key(secret: WasmRoomSecret, cfg: WasmNamespaceConfig, bucket: string): Uint8Array;
export function wasm_xwing_decaps(seed: Uint8Array, ct: Uint8Array): Uint8Array | undefined;
export function wasm_seal_mailbox_blob(cfg: WasmNamespaceConfig, mailbox_room_id: string, k_mbx: Uint8Array, random_iv: Uint8Array, inner_json: string): Uint8Array;
export function wasm_verify_revocation_tombstone_json(cfg: WasmNamespaceConfig, tombstone_json: string): string | undefined;
export function generate_blob_key(): string;
export function wasm_unpad(buf: Uint8Array): Uint8Array | undefined;
export function wasm_is_valid_peer_id(peer_id: string): boolean;
export function wasm_padded_length(input_len: number): number | undefined;
export function cidv1_from_base32(cid_str: string): Uint8Array;
export function pack_encrypted_blob_to_car(plaintext: Uint8Array, key_b64url: string, chunk_size: number): any;
export function wasm_mlkem1024_public(seed: Uint8Array): Uint8Array;
export function wasm_open_mailbox_blob(cfg: WasmNamespaceConfig, mailbox_room_id: string, k_mbx: Uint8Array, blob: Uint8Array, max_json_depth: number): string | undefined;
export function wasm_scrub_ice_candidate(candidate: string, allow_direct: boolean): string | undefined;
export function canonical_manifest_cid(chunk_size: number, total_size: number, merkle_root_b64url: string, chunk_cids_json: string): string;
export function wasm_sframe_make_kid(epoch_b64: string, ratchet_step: number, stream_slot: number): string;
export function unpack_and_decrypt_car(car_bytes: Uint8Array, descriptor_json: string, max_car_bytes: number): Uint8Array;
export function validate_blob_descriptor_json(bytes: Uint8Array, max_size: number, allow_url: boolean): string | undefined;
export function wasm_verify_delegation_cert_json(cfg: WasmNamespaceConfig, cert_json: string, required_cap: number, now_unix_s?: number | null): string | undefined;
export function wasm_pad(data: Uint8Array): Uint8Array;
export function wasm_verify_identity_assertion_at_json(cfg: WasmNamespaceConfig, room_id: string, peer_id: string, rk_b64url: string, assertion_json: string, now_unix_s?: number | null): string | undefined;
export function wasm_scrubbed_url_without_fragment(url: string): string;
export function wasm_encode_invite_fragment(secret: WasmRoomSecret, param?: string | null): string;
export function wasm_derive_sig_key(secret: WasmRoomSecret, cfg: WasmNamespaceConfig, peer_id: string): Uint8Array;
export function wasm_generate_peer_id(): string;
export function wasm_split_into_chunks_json(enc: string, payload: Uint8Array, slice_size: number): string;
export function encode_ap2f_frame(kind: number, transfer_id: Uint8Array, index: number, total: number, target_peer: string | null | undefined, body: Uint8Array): Uint8Array;
export function wasm_sframe_split_kid_json(kid_hex: string): string;
export function wasm_pairing_safety_number_json(cfg: WasmNamespaceConfig, root_ed_pub: Uint8Array, root_mldsa_pub: Uint8Array, req_json: string): string;
export function wasm_sframe_encode_header(kid_hex: string, ctr_hex: string): Uint8Array;
export function blob_merkle_proof(leaves_json: string, index: number): Uint8Array;
export function wasm_sframe_decode_header_json(bytes: Uint8Array): string | undefined;
export function wasm_chunk_id(enc: string, n: number, payload: Uint8Array): string;
export function encrypt_blob_chunk(key_b64url: string, chunk_size: number, total_size: number, index: number, is_last: boolean, plaintext: Uint8Array): Uint8Array;
export function wasm_derive_pubsub_topic(secret: WasmRoomSecret, cfg: WasmNamespaceConfig): string;
export function wasm_verify_delegation_cert_with_revocations_json(cfg: WasmNamespaceConfig, cert_json: string, required_cap: number, now_unix_s: number | null | undefined, revocations: WasmRevocationStore): string | undefined;
export function verify_blob_plaintext(descriptor_json: string, plaintext: Uint8Array): boolean;
export function wasm_parse_public_bundle_b64url(b64url: string): string | undefined;
export function wasm_delegation_cert_hash_b64(cfg: WasmNamespaceConfig, cert_json: string): string | undefined;
export function wasm_derive_room_id(secret: WasmRoomSecret, cfg: WasmNamespaceConfig): string;
export function blob_merkle_root(leaves_json: string): Uint8Array;
export function wasm_mailbox_bucket_for_write(unix_epoch_s: number, mode: string, lookback_days: number): string;
export function verify_blob_merkle_proof(leaf_bytes: Uint8Array, proof_bytes: Uint8Array, expected_root: Uint8Array): boolean;
export function wasm_verify_identity_assertion(cfg: WasmNamespaceConfig, room_id: string, peer_id: string, rk_b64url: string, assertion_json: string): string | undefined;
export function wasm_mlkem1024_decaps(seed: Uint8Array, ct: Uint8Array): Uint8Array | undefined;
export function wasm_allows_direct_in_mesh(a: string, b: string, verified_members_json: string, max_direct_peers?: number | null): boolean;
export function cidv1_to_base32(cid_bytes: Uint8Array): string;
export function decrypt_blob_chunk(key_b64url: string, chunk_size: number, total_size: number, index: number, is_last: boolean, ciphertext: Uint8Array): Uint8Array | undefined;
export function validate_blob_url(url: string): boolean;
export class WasmChunkReassembler {
  free(): void;
  expire_json(now_ms: number): string;
  constructor(max_concurrent: number, max_bytes: number, max_age_ms: number);
  push_json(now_ms: number, chunk_json: string): string;
}
export class WasmEphemeralRoomKem {
  private constructor();
  free(): void;
  public_bytes(): Uint8Array;
  public_b64url(): string;
  toString(): string;
  static generate(): WasmEphemeralRoomKem;
  static from_seed(seed: Uint8Array): WasmEphemeralRoomKem;
}
export class WasmHybridIdentity {
  private constructor();
  free(): void;
  sign_bundle(cfg: WasmNamespaceConfig, kx: Uint8Array, xw: Uint8Array, mk: Uint8Array): string;
  clone_handle(): WasmHybridIdentity;
  static from_key_seeds(ed_seed: Uint8Array, mldsa_seed: Uint8Array): WasmHybridIdentity;
  assert_for_room(cfg: WasmNamespaceConfig, room_id: string, peer_id: string, rk_b64url: string): string;
  delegation_json(): string | undefined;
  fingerprint_json(): string;
  static from_seed_b64url(seed_b64url: string, cfg: WasmNamespaceConfig): WasmHybridIdentity;
  toString(): string;
  with_delegation_json(cfg: WasmNamespaceConfig, cert_json: string): WasmHybridIdentity;
  static from_key_seeds_b64url(ed_seed_b64url: string, mldsa_seed_b64url: string): WasmHybridIdentity;
  sign_bundle_deterministic(cfg: WasmNamespaceConfig, kx: Uint8Array, xw: Uint8Array, mk: Uint8Array, mldsa_sign_seed: Uint8Array): string;
  effective_fingerprint_json(): string;
  issue_delegation_cert_json(cfg: WasmNamespaceConfig, req_json: string, serial: number, issued_at: number, expires_at: number, capabilities: number): string;
  assert_for_room_deterministic(cfg: WasmNamespaceConfig, room_id: string, peer_id: string, rk_b64url: string, mldsa_sign_seed: Uint8Array): string;
  create_device_link_request_json(cfg: WasmNamespaceConfig, device_label: string): string;
  issue_revocation_tombstone_json(cfg: WasmNamespaceConfig, rev_seq: number, issued_at: number, revoked_device_hex: string | null | undefined, revoked_serial: number | null | undefined, min_valid_serial: number): string;
  ed_pub(): Uint8Array;
  static generate(cfg: WasmNamespaceConfig): WasmHybridIdentity;
  static from_seed(seed: Uint8Array, cfg: WasmNamespaceConfig): WasmHybridIdentity;
  mldsa_pub(): Uint8Array;
}
export class WasmInboundSenderKey {
  private constructor();
  free(): void;
  static unwrap_skey(cfg: WasmNamespaceConfig, room_id: string, from: string, to: string, our_kem: WasmEphemeralRoomKem, skey_json: string): WasmInboundSenderKey | undefined;
  open_data_json(cfg: WasmNamespaceConfig, room_id: string, from: string, envelope_json: string): Uint8Array | undefined;
  open_data_binary(cfg: WasmNamespaceConfig, room_id: string, from: string, frame: Uint8Array): Uint8Array | undefined;
  toString(): string;
  install_update_json(cfg: WasmNamespaceConfig, room_id: string, from: string, to: string, our_kem: WasmEphemeralRoomKem, skey_json: string): boolean;
  epoch(): Uint8Array;
}
export class WasmInviteData {
  private constructor();
  free(): void;
  take_secret(): WasmRoomSecret;
  endpoints_json(): string;
  toString(): string;
}
export class WasmMailboxEngine {
  free(): void;
  set_cursor_for(endpoint_id: string, bucket: string, seq_decimal: string): void;
  poll_targets_json(now_unix_s: number): string;
  build_deposit_json(now_unix_s: number, inner_json: string): string;
  ingest_polled_json(bucket: string, oldest_seq: string | null | undefined, items_json: string): string;
  export_cursors_json(): string;
  import_cursors_json(cursors_json: string): void;
  poll_targets_for_json(endpoint_id: string, now_unix_s: number): string;
  ingest_polled_for_json(endpoint_id: string, bucket: string, oldest_seq: string | null | undefined, items_json: string): string;
  open_blob_in_bucket_json(bucket: string, blob: Uint8Array): string | undefined;
  build_deposit_with_iv_json(now_unix_s: number, inner_json: string, random_iv: Uint8Array): string;
  ingest_polled_items_for_json(endpoint_id: string, bucket: string, oldest_seq: string | null | undefined, items_json: string): string;
  build_revocation_deposit_json(now_unix_s: number, tombstone_json: string): string;
  constructor(cfg: WasmNamespaceConfig, secret: WasmRoomSecret, rotation_mode: string, lookback_days: number);
}
export class WasmMediaEpochKey {
  private constructor();
  free(): void;
  sender_peer_id(): string;
  derive_step_json(ratchet_step: number, stream_slot: number): string;
  toString(): string;
  gen(): number;
  epoch_b64(): string;
}
export class WasmNamespaceConfig {
  free(): void;
  channel_label(): string;
  storage_prefix(): string;
  constructor(namespace: string, channel_label?: string | null, storage_prefix?: string | null);
  namespace(): string;
}
export class WasmOutboundSenderKey {
  private constructor();
  free(): void;
  static from_parts(epoch: Uint8Array, ck: Uint8Array, ssk: Uint8Array, created_at_ms: number): WasmOutboundSenderKey;
  seal_data_json(cfg: WasmNamespaceConfig, room_id: string, from: string, inner_json: string): string;
  seal_data_binary(cfg: WasmNamespaceConfig, room_id: string, from: string, payload: Uint8Array): Uint8Array;
  toString(): string;
  wrap_for_peer_with_seed(cfg: WasmNamespaceConfig, room_id: string, from: string, to: string, their_rk: Uint8Array, encap_seed: Uint8Array, wrap_iv: Uint8Array): string;
}
export class WasmPrivateBundle {
  private constructor();
  free(): void;
  static from_seeds(kx: Uint8Array, xw: Uint8Array, mk: Uint8Array): WasmPrivateBundle;
  public_bundle_json(bundle_id_json?: string | null): string;
  sign_with_identity(identity: WasmHybridIdentity, cfg: WasmNamespaceConfig): string;
  toString(): string;
  public_bundle_b64url(bundle_id_json?: string | null): string;
  sign_with_identity_deterministic(identity: WasmHybridIdentity, cfg: WasmNamespaceConfig, mldsa_sign_seed: Uint8Array): string;
  static generate(): WasmPrivateBundle;
}
export class WasmReplayWindow {
  free(): void;
  open_control(cfg: WasmNamespaceConfig, room_id: string, from: string, to: string, k_sig: Uint8Array, envelope_json: string, max_json_depth: number): string | undefined;
  constructor();
}
export class WasmRevocationStore {
  free(): void;
  generation(): number;
  unpin_root(root_fp_hex: string): void;
  ingest_json(cfg: WasmNamespaceConfig, tombstone_json: string): boolean;
  observe_root(root_fp_hex: string): void;
  min_valid_serial(root_fp_hex: string): number;
  toString(): string;
  ingest_tracked_json(cfg: WasmNamespaceConfig, tombstone_json: string): boolean;
  is_cert_revoked_json(cfg: WasmNamespaceConfig, cert_json: string): boolean;
  constructor();
  to_json(): string;
  pin_root(root_fp_hex: string): void;
  static from_json(cfg: WasmNamespaceConfig, store_json: string): WasmRevocationStore;
  is_pinned(root_fp_hex: string): boolean;
}
export class WasmRoomEngine {
  free(): void;
  enable_media(now_ms: number, enabled: boolean): string;
  pubsub_topic(): string;
  self_peer_id(): string;
  media_enabled(): boolean;
  peer_transport(peer_id: string): string | undefined;
  revocations_json(): string;
  handle_input_json(now_ms: number, input_json: string): string;
  inbound_media_key(peer_id: string, now_ms: number): WasmMediaEpochKey | undefined;
  peer_allow_direct(peer_id: string): boolean;
  send_json_to_json(now_ms: number, to: string, payload_json: string): string;
  current_skey_epoch(): Uint8Array;
  outbound_media_key(now_ms: number): WasmMediaEpochKey;
  toString(): string;
  recommended_tick_ms(): number;
  send_binary_to_json(now_ms: number, to: string, data: Uint8Array): string;
  verified_peers_json(): string;
  peer_delegation_json(peer_id: string): string | undefined;
  peer_public_keys_json(peer_id: string): string | undefined;
  self_delegation_usable(now_ms: number): boolean;
  send_media_signal_json(now_ms: number, to: string, payload_json: string): string;
  export_revocations_into(store: WasmRevocationStore): void;
  peer_safety_number_json(peer_id: string, now_ms: number): string | undefined;
  rotate_media_epoch_json(now_ms: number): string;
  import_revocations_store(now_ms: number, store: WasmRevocationStore): string;
  media_safety_number_json(now_ms: number): string | undefined;
  peer_media_rtc_policy_json(peer_id: string, now_ms: number): string;
  sync_from_revocations_json(now_ms: number, store: WasmRevocationStore): string;
  drain_pending_commands_json(): string;
  constructor(cfg: WasmNamespaceConfig, secret: WasmRoomSecret, self_peer_id: string, identity: WasmHybridIdentity | null | undefined, ip_privacy: string, has_turn_servers: boolean, limits_json: string | null | undefined, now_ms: number);
  room_id(): string;
  pin_root(root_fp_hex: string): void;
}
export class WasmRoomSecret {
  private constructor();
  free(): void;
  static from_bytes(bytes: Uint8Array): WasmRoomSecret;
  static from_b64url(s: string): WasmRoomSecret;
  toString(): string;
  as_bytes(): Uint8Array;
  static generate(): WasmRoomSecret;
  to_b64url(): string;
}
export class WasmSFrameReceiver {
  free(): void;
  install_epoch(epoch_key: WasmMediaEpochKey, now_ms: number, purge_prior: boolean): boolean;
  purge_prior_epochs(): void;
  toString(): string;
  constructor(sender_peer_id: string);
  open(now_ms: number, frame: Uint8Array, metadata: Uint8Array, unencrypted_prefix_bytes: number): Uint8Array | undefined;
  clear(): void;
}
export class WasmSFrameSender {
  free(): void;
  ratchet_step(): number;
  install_epoch(epoch_key: WasmMediaEpochKey): string;
  current_kid_hex(): string | undefined;
  ratchet_forward(): string;
  toString(): string;
  constructor(epoch_key: WasmMediaEpochKey, stream_slot: number);
  seal(frame: Uint8Array, metadata: Uint8Array, unencrypted_prefix_bytes: number): Uint8Array;
  clear(): void;
  ctr_hex(): string;
  is_active(): boolean;
  static new_empty(stream_slot: number): WasmSFrameSender;
}
export class WasmSealedStateGuard {
  free(): void;
  static with_expected(generation: bigint, save_token: Uint8Array): WasmSealedStateGuard;
  last_generation(): bigint | undefined;
  last_save_token(): Uint8Array | undefined;
  constructor();
  slot(): string | undefined;
  static for_slot(slot: string): WasmSealedStateGuard;
  set_slot(slot: string): void;
}
export class WasmSession {
  private constructor();
  free(): void;
  open_at_json(envelope: Uint8Array, now_unix_s: number): string;
  static import_sealed(cfg: WasmNamespaceConfig, storage_key: Uint8Array, blob: Uint8Array, expected: WasmSealedStateGuard): WasmSessionImportResult;
  safety_number(): string;
  seal_with_nonce(their_bundle_json: string | null | undefined, context: string | null | undefined, plaintext: Uint8Array, nonce: Uint8Array): Uint8Array;
  static begin_with_seeds(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, their_bundle_json: string, context: string, ek: Uint8Array, xw_encap: Uint8Array, mk_encap: Uint8Array, dh_ratchet: Uint8Array, kem_ratchet: Uint8Array): WasmSession;
  static import_sealed_at(cfg: WasmNamespaceConfig, storage_key: Uint8Array, blob: Uint8Array, expected: WasmSealedStateGuard, now_unix_s: number): WasmSessionImportResult;
  session_hash_b64(): string;
  export_sealed_json(storage_key: Uint8Array, guard: WasmSealedStateGuard): string;
  matches_header_tag(envelope: Uint8Array): boolean;
  peer_identity_json(): string | undefined;
  safety_number_json(): string;
  toString(): string;
  open_with_seeds_json(envelope: Uint8Array, dh_ratchet: Uint8Array, kem_ratchet: Uint8Array, xw_encap: Uint8Array, auth_encap: Uint8Array): string;
  peer_delegation_json(): string | undefined;
  peer_delegation_valid(now_unix_s: number): boolean;
  seal_with_revocations(their_bundle_json: string | null | undefined, context: string | null | undefined, plaintext: Uint8Array, now_unix_s: number, revocations: WasmRevocationStore): Uint8Array;
  static begin_with_revocations(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, their_bundle_json: string, context: string, now_unix_s: number | null | undefined, revocations: WasmRevocationStore): WasmSession;
  prepare_responder_turn(): void;
  static accept_with_revocations(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, envelope: Uint8Array, context: string, now_unix_s: number | null | undefined, revocations: WasmRevocationStore): WasmSessionAcceptResult | undefined;
  open_with_revocations_json(envelope: Uint8Array, now_unix_s: number, revocations: WasmRevocationStore): string;
  static import_sealed_with_revocations(cfg: WasmNamespaceConfig, storage_key: Uint8Array, blob: Uint8Array, expected: WasmSealedStateGuard, now_unix_s: number, revocations: WasmRevocationStore): WasmSessionImportResult;
  export_sealed_deterministic_json(storage_key: Uint8Array, guard: WasmSealedStateGuard, nonce: Uint8Array, save_token: Uint8Array): string;
  prepare_responder_turn_with_seeds(dh_ratchet: Uint8Array, kem_ratchet: Uint8Array, xw_encap: Uint8Array, auth_encap: Uint8Array): void;
  peer_delegation_valid_with_revocations(now_unix_s: number, revocations: WasmRevocationStore): boolean;
  seal(their_bundle_json: string | null | undefined, context: string | null | undefined, plaintext: Uint8Array): Uint8Array;
  static begin(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, their_bundle_json: string, context: string): WasmSession;
  static accept(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, envelope: Uint8Array, context: string): WasmSessionAcceptResult | undefined;
  seal_at(their_bundle_json: string | null | undefined, context: string | null | undefined, plaintext: Uint8Array, now_unix_s: number): Uint8Array;
  static begin_at(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, their_bundle_json: string, context: string, now_unix_s?: number | null): WasmSession;
  can_seal(): boolean;
  static accept_at(cfg: WasmNamespaceConfig, me: WasmPrivateBundle, my_id_json: string | null | undefined, envelope: Uint8Array, context: string, now_unix_s?: number | null): WasmSessionAcceptResult | undefined;
  open_json(envelope: Uint8Array): string;
}
export class WasmSessionAcceptResult {
  private constructor();
  free(): void;
  take_session(): WasmSession;
  take_plaintext(): Uint8Array;
  plaintext(): Uint8Array;
}
export class WasmSessionImportResult {
  private constructor();
  free(): void;
  take_guard(): WasmSealedStateGuard;
  take_session(): WasmSession;
}
