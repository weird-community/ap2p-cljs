(ns ap2p.identity
  "Room secrets, peer IDs, hybrid PQ identities (Ed25519 + ML-DSA-65), and fingerprints."
  (:require [ap2p.impl.wasm :as impl]))

(defn init!
  "Initializes the underlying cryptographic core."
  ([] (impl/init!))
  ([opts] (impl/init! opts)))

(defn generate-secret [] (impl/generate-secret))
(defn secret-from-bytes [bytes] (impl/secret-from-bytes bytes))
(defn secret-from-b64url [s] (impl/secret-from-b64url s))
(defn secret->b64url [secret] (impl/secret->b64url secret))
(defn secret->bytes [secret] (impl/secret->bytes secret))

(defn generate-peer-id [] (impl/generate-peer-id))
(defn valid-peer-id? [s] (impl/valid-peer-id? s))

(defn emoji-table [] (impl/emoji-table))

(def cap-room 0x01)
(def cap-session 0x02)
(def cap-mailbox 0x04)
(def cap-all 0x07)

(defn generate-identity [cfg] (impl/generate-identity cfg))
(defn identity-from-seed [seed-bytes cfg] (impl/identity-from-seed seed-bytes cfg))
(defn identity-from-b64url [seed-b64 cfg] (impl/identity-from-b64url seed-b64 cfg))
(defn from-key-seeds [ed-seed mldsa-seed] (impl/identity-from-key-seeds ed-seed mldsa-seed))
(defn from-key-seeds-b64url [ed-b64 mldsa-b64] (impl/identity-from-key-seeds-b64url ed-b64 mldsa-b64))
(defn ed-pub [identity] (impl/identity-ed-pub identity))
(defn mldsa-pub [identity] (impl/identity-mldsa-pub identity))
(defn fingerprint [identity] (impl/identity-fingerprint identity))
(defn effective-fingerprint [identity] (impl/identity-effective-fingerprint identity))
(defn delegation [identity] (impl/identity-delegation identity))
(defn with-delegation [identity cfg cert] (impl/identity-with-delegation identity cfg cert))
(defn create-device-link-request [identity cfg device-label]
  (impl/identity-create-device-link-request identity cfg device-label))
(defn issue-delegation-cert [identity cfg req serial issued-at expires-at capabilities]
  (impl/identity-issue-delegation-cert identity cfg req serial issued-at expires-at capabilities))
(defn issue-revocation-tombstone
  ([identity cfg rev-seq issued-at min-valid-serial]
   (impl/identity-issue-revocation-tombstone identity cfg rev-seq issued-at min-valid-serial {}))
  ([identity cfg rev-seq issued-at min-valid-serial opts]
   (impl/identity-issue-revocation-tombstone identity cfg rev-seq issued-at min-valid-serial opts)))
(defn pairing-safety-number [cfg root-ed-pub root-mldsa-pub req]
  (impl/pairing-safety-number cfg root-ed-pub root-mldsa-pub req))
(defn verify-delegation-cert
  ([cfg cert required-cap] (impl/verify-delegation-cert cfg cert required-cap))
  ([cfg cert required-cap opts] (impl/verify-delegation-cert cfg cert required-cap opts)))
(defn verify-revocation-tombstone [cfg tombstone]
  (impl/verify-revocation-tombstone cfg tombstone))

(defn make-revocation-store [] (impl/make-revocation-store))
(defn revocation-store-from-json [cfg s] (impl/revocation-store-from-json cfg s))
(defn revocation-store->json [store] (impl/revocation-store->json store))
(defn pin-root! [store root-hex] (impl/revocation-pin-root! store root-hex))
(defn unpin-root! [store root-hex] (impl/revocation-unpin-root! store root-hex))
(defn pinned? [store root-hex] (impl/revocation-pinned? store root-hex))
(defn ingest-revocation! [store cfg tombstone] (impl/revocation-ingest! store cfg tombstone))
(defn ingest-tracked-revocation! [store cfg tombstone] (impl/revocation-ingest-tracked! store cfg tombstone))
(defn observe-root! [store root-hex] (impl/revocation-observe-root! store root-hex))
(defn cert-revoked? [store cfg cert] (impl/revocation-cert-revoked? store cfg cert))
(defn min-valid-serial [store root-hex] (impl/revocation-min-valid-serial store root-hex))

(defn assert-for-room [identity cfg room-id peer-id rk-b64url]
  (impl/identity-assert-for-room identity cfg room-id peer-id rk-b64url))
(defn verify-assertion [cfg room-id peer-id rk-b64url assertion]
  (impl/verify-identity-assertion cfg room-id peer-id rk-b64url assertion))
(defn verify-assertion-at
  ([cfg room-id peer-id rk-b64url assertion]
   (impl/verify-identity-assertion-at cfg room-id peer-id rk-b64url assertion nil))
  ([cfg room-id peer-id rk-b64url assertion opts]
   (impl/verify-identity-assertion-at cfg room-id peer-id rk-b64url assertion opts)))

(defn close!
  "Frees any opaque handle idempotently."
  [handle]
  (impl/close! handle))
