(ns ap2p.session
  "Post-quantum 1:1 sealed double-ratchet sessions and anti-rollback custody."
  (:require [ap2p.impl.custody :as custody]
            [ap2p.impl.wasm :as impl]))

(defn generate-bundle [] (impl/generate-bundle))
(defn bundle-from-seeds [kx xw mk] (impl/bundle-from-seeds kx xw mk))
(defn sign-bundle [bundle identity cfg] (impl/sign-bundle bundle identity cfg))
(defn public-bundle
  ([bundle] (impl/public-bundle bundle nil))
  ([bundle bundle-id] (impl/public-bundle bundle bundle-id)))
(defn public-bundle->b64url
  ([bundle] (impl/public-bundle->b64url bundle nil))
  ([bundle bundle-id] (impl/public-bundle->b64url bundle bundle-id)))
(defn public-bundle-from-b64url [s] (impl/public-bundle-from-b64url s))

(defn begin
  ([cfg me their-bundle context] (impl/session-begin cfg me their-bundle context nil nil))
  ([cfg me their-bundle context my-id] (impl/session-begin cfg me their-bundle context my-id nil))
  ([cfg me their-bundle context my-id opts] (impl/session-begin cfg me their-bundle context my-id opts)))

(defn accept
  ([cfg me envelope-bytes context] (impl/session-accept cfg me envelope-bytes context nil nil))
  ([cfg me envelope-bytes context my-id] (impl/session-accept cfg me envelope-bytes context my-id nil))
  ([cfg me envelope-bytes context my-id opts] (impl/session-accept cfg me envelope-bytes context my-id opts)))

(defn prepare-responder-turn! [session] (impl/session-prepare-responder-turn! session))
(defn can-seal? [session] (impl/session-can-seal? session))
(defn seal!
  ([session plaintext-bytes] (impl/session-seal! session plaintext-bytes nil))
  ([session plaintext-bytes target-opts] (impl/session-seal! session plaintext-bytes target-opts)))
(defn open!
  ([session envelope-bytes] (impl/session-open! session envelope-bytes nil))
  ([session envelope-bytes opts] (impl/session-open! session envelope-bytes opts)))
(defn peer-delegation-valid?
  ([session] (impl/session-peer-delegation-valid? session nil))
  ([session opts] (impl/session-peer-delegation-valid? session opts)))
(defn matches-header-tag? [session envelope-bytes] (impl/session-matches-header-tag? session envelope-bytes))
(defn safety-number [session] (impl/session-safety-number session))
(defn safety-number-groups [session] (impl/session-safety-number-groups session))
(defn peer-identity [session] (impl/session-peer-identity session))
(defn peer-delegation [session] (impl/session-peer-delegation session))

(defn make-guard [] (impl/make-guard))
(defn guard-for-slot [slot] (impl/guard-for-slot slot))
(defn guard-set-slot! [guard slot] (impl/guard-set-slot! guard slot))
(defn guard-slot [guard] (impl/guard-slot guard))
(defn guard-with-expected [generation save-token-bytes] (impl/guard-with-expected generation save-token-bytes))
(defn guard-info [guard] (impl/guard-info guard))
(defn export-sealed! [session storage-key-bytes guard] (impl/session-export-sealed! session storage-key-bytes guard))
(defn import-sealed
  ([cfg storage-key-bytes blob-bytes expected-guard]
   (impl/session-import-sealed cfg storage-key-bytes blob-bytes expected-guard nil))
  ([cfg storage-key-bytes blob-bytes expected-guard opts]
   (impl/session-import-sealed cfg storage-key-bytes blob-bytes expected-guard opts)))

(defn open-file-custody! [dir cfg] (custody/open-file-custody! dir cfg))
(defn make-webcrypto-custody
  ([cfg store-atom] (custody/make-webcrypto-custody cfg store-atom))
  ([cfg store-atom opts] (custody/make-webcrypto-custody cfg store-atom opts)))
(defn save-session! [c session-id session guard] (custody/save-session! c session-id session guard))
(defn load-session!
  ([c session-id expected-guard] (custody/load-session! c session-id expected-guard nil))
  ([c session-id expected-guard opts] (custody/load-session! c session-id expected-guard opts)))
(defn seal-and-save!
  ([c session-id session guard plaintext-bytes] (custody/seal-and-save! c session-id session guard plaintext-bytes nil))
  ([c session-id session guard plaintext-bytes target-opts] (custody/seal-and-save! c session-id session guard plaintext-bytes target-opts)))

(defn close!
  "Frees any opaque handle idempotently."
  [handle]
  (impl/close! handle))
