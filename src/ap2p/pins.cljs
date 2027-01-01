(ns ap2p.pins
  "Pure ClojureScript API for encrypted IPFS CIDv1/CARv1 pinning sidekicks
   and resumable AP2F v1 live DataChannel blob streaming."
  (:require [ap2p.impl.pins :as impl]))

(def default-max-stream-blob-bytes impl/default-max-stream-bytes)

(defn connect
  "Constructs a pinning client over :base-url or :endpoints vector."
  [opts]
  (impl/make-pin-client opts))

(defn put-blob!
  "Encrypts PLAINTEXT and uploads via fast CARv1 (<= 64 MiB), falling back to
   resumable block-by-block upload + manifest commit (<= 256 MiB)."
  ([client plaintext] (impl/put-blob! client plaintext))
  ([client plaintext chunk-size] (impl/put-blob! client plaintext chunk-size)))

(defn put-blob-chunked!
  ([client plaintext] (impl/put-blob-chunked! client plaintext))
  ([client plaintext opts] (impl/put-blob-chunked! client plaintext opts)))

(defn get-blob!
  "Fetches, verifies, and decrypts the blob named by DESC."
  ([client desc] (impl/get-blob! client desc))
  ([client desc max-car-bytes] (impl/get-blob! client desc max-car-bytes)))

(defn get-blob-chunked!
  ([client desc] (impl/get-blob-chunked! client desc))
  ([client desc opts] (impl/get-blob-chunked! client desc opts)))

(defn commit-manifest! [client root-cid manifest-bytes] (impl/commit-manifest! client root-cid manifest-bytes))

(defn put-block! [client data] (impl/put-block! client data))
(defn get-block! [client cid-str] (impl/get-block! client cid-str))
(defn has-block! [client cid-str] (impl/has-block! client cid-str))
(defn delete-pin! [client cid-str] (impl/delete-pin! client cid-str))

(defn pin-blob-store
  "Adapts CLIENT to the {:put! :get!} interface expected by CRDT providers."
  ([client] (impl/pin-blob-store client))
  ([client chunk-size] (impl/pin-blob-store client chunk-size)))

(defn make-sender
  ([target-peer plaintext] (impl/make-sender target-peer plaintext))
  ([target-peer plaintext chunk-size] (impl/make-sender target-peer plaintext chunk-size))
  ([target-peer plaintext chunk-size window-chunks] (impl/make-sender target-peer plaintext chunk-size window-chunks)))

(defn sender-offer-frame [sender] (impl/sender-offer-frame sender))
(defn sender-handle-frame! [sender from-peer raw] (impl/sender-handle-frame! sender from-peer raw))

(defn make-receiver
  ([self-peer] (impl/make-receiver self-peer))
  ([self-peer max-blob-bytes] (impl/make-receiver self-peer max-blob-bytes))
  ([self-peer max-blob-bytes max-concurrent] (impl/make-receiver self-peer max-blob-bytes max-concurrent)))

(defn receiver-handle-frame! [recv from-peer raw] (impl/receiver-handle-frame! recv from-peer raw))
(defn receiver-resume-request [recv tid-hex] (impl/receiver-resume-request recv tid-hex))
(defn receiver-take-completed! [recv tid-hex] (impl/receiver-take-completed! recv tid-hex))
