(ns ap2p.media
  "Pure public API for post-quantum end-to-end encrypted real-time media
   (RFC 9605 AES-256-GCM-SHA512-128) and encoded frame transforms."
  (:require [ap2p.impl.media :as impl]))

(defn make-kid
  "Packs EPOCH (4 bytes), RATCHET-STEP (24-bit), and STREAM-SLOT (8-bit) into a 16-char hex KID."
  [epoch-bytes ratchet-step stream-slot]
  (impl/make-kid epoch-bytes ratchet-step stream-slot))

(defn split-kid
  "Unpacks a 16-char hex KID into {:epoch :ratchet-step :stream-slot}."
  [kid-hex]
  (impl/split-kid kid-hex))

(defn encode-header
  "Encodes canonical minimal header bytes from KID-HEX and CTR-HEX."
  [kid-hex ctr-hex]
  (impl/encode-header kid-hex ctr-hex))

(defn decode-header
  "Decodes canonical minimal header bytes into {:kid-hex :ctr-hex :encoded-len}, or nil."
  [bytes]
  (impl/decode-header bytes))

(defn media-key-epoch [media-key] (impl/media-key-epoch media-key))
(defn media-key-gen [media-key] (impl/media-key-gen media-key))
(defn media-key-sender [media-key] (impl/media-key-sender media-key))
(defn media-key-derive-step [media-key ratchet-step stream-slot]
  (impl/media-key-derive-step media-key ratchet-step stream-slot))

(defn make-sender
  "Creates a stateful frame encryptor for STREAM-SLOT using optional EPOCH-KEY."
  [epoch-key stream-slot]
  (impl/make-sender epoch-key stream-slot))

(defn sender-active? [tx] (impl/sender-active? tx))
(defn sender-install-epoch! [tx epoch-key] (impl/sender-install-epoch! tx epoch-key))
(defn sender-ratchet! [tx] (impl/sender-ratchet! tx))
(defn sender-kid [tx] (impl/sender-kid tx))
(defn sender-step [tx] (impl/sender-step tx))
(defn sender-ctr [tx] (impl/sender-ctr tx))
(defn sender-clear! [tx] (impl/sender-clear! tx))
(defn sender-seal
  "Encrypts FRAME bytes with optional METADATA bytes and UNENCRYPTED-PREFIX-BYTES."
  ([tx frame] (impl/sender-seal tx frame [] 0))
  ([tx frame metadata] (impl/sender-seal tx frame metadata 0))
  ([tx frame metadata unencrypted-prefix-bytes]
   (impl/sender-seal tx frame metadata unencrypted-prefix-bytes)))

(defn make-receiver
  "Creates a stateful per-peer frame decryptor bound to SENDER-PEER-ID."
  [sender-peer-id]
  (impl/make-receiver sender-peer-id))

(defn receiver-install-epoch!
  ([rx epoch-key] (impl/receiver-install-epoch! rx epoch-key false))
  ([rx epoch-key purge-prior?] (impl/receiver-install-epoch! rx epoch-key purge-prior?))
  ([rx epoch-key now-ms purge-prior?] (impl/receiver-install-epoch! rx epoch-key now-ms purge-prior?)))

(defn receiver-purge-prior! [rx] (impl/receiver-purge-prior! rx))
(defn receiver-clear! [rx] (impl/receiver-clear! rx))
(defn receiver-open
  ([rx frame] (impl/receiver-open rx frame [] 0))
  ([rx frame metadata] (impl/receiver-open rx frame metadata 0))
  ([rx frame metadata unencrypted-prefix-bytes]
   (impl/receiver-open rx frame metadata unencrypted-prefix-bytes))
  ([rx frame metadata unencrypted-prefix-bytes now-ms]
   (impl/receiver-open rx frame metadata unencrypted-prefix-bytes now-ms)))

(defn close! [handle] (impl/close! handle))

(defn create-transform-controller
  "Creates a dedicated worker-backed encoded-transform controller."
  []
  (impl/create-transform-controller))

(defn set-sender-epoch! [ctrl stream-slot epoch-key]
  (impl/set-sender-epoch! ctrl stream-slot epoch-key))

(defn set-receiver-epoch!
  ([ctrl peer-id epoch-key] (impl/set-receiver-epoch! ctrl peer-id epoch-key false))
  ([ctrl peer-id epoch-key purge-prior?] (impl/set-receiver-epoch! ctrl peer-id epoch-key purge-prior?)))

(defn ratchet-sender! [ctrl stream-slot]
  (impl/ratchet-sender! ctrl stream-slot))

(defn clear-sender! [ctrl stream-slot]
  (impl/clear-sender! ctrl stream-slot))

(defn remove-peer!
  ([ctrl peer-id] (impl/remove-peer! ctrl peer-id true))
  ([ctrl peer-id purge-prior?] (impl/remove-peer! ctrl peer-id purge-prior?)))

(defn purge-all-priors! [ctrl]
  (impl/purge-all-priors! ctrl))

(defn attach-sender-transform! [ctrl sender opts]
  (impl/attach-sender-transform! ctrl sender opts))

(defn attach-receiver-transform! [ctrl receiver peer-id opts]
  (impl/attach-receiver-transform! ctrl receiver peer-id opts))

(defn process-frame-in-worker
  "Processes a single encoded frame inside the worker (returns a promise resolving to byte vector or nil)."
  [ctrl direction bytes opts]
  (impl/process-frame-in-worker ctrl direction bytes opts))

(defn start-media-session!
  "Binds an encrypted media session to ROOM, enforcing peer media RTC policy and header scrubbing."
  ([room] (impl/start-media-session! room {}))
  ([room opts] (impl/start-media-session! room opts)))
