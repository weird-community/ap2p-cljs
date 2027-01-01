(ns ap2p.mailbox
  "Encrypted offline mailbox client returning core.async channels."
  (:require [ap2p.impl.transport :as transport]))

(defn connect
  "Constructs a mailbox client handle over :base-url (or :endpoints vector of
   {:base-url :token :host-header :origin-header :proxy}), :config, :secret,
   optional :rotation, :host-header, :origin-header, :token, and :proxy."
  [opts]
  (transport/make-mailbox opts))

(defn deposit!
  "Encrypts and deposits a JSON-compatible PAYLOAD. Returns a channel
   yielding {:bucket s :seq s} or {:error msg}."
  [mbx payload]
  (transport/mbx-deposit! mbx payload))

(defn deposit-bytes!
  "Encrypts and deposits a byte vector. Returns a channel yielding
   {:bucket s :seq s} or {:error msg}."
  [mbx bytes]
  (transport/mbx-deposit-bytes! mbx bytes))

(defn deposit-revocation!
  "Encrypts and deposits a verified revocation tombstone. Returns a channel
   yielding {:bucket s :seq s} or {:error msg}."
  [mbx tombstone]
  (transport/mbx-deposit-revocation! mbx tombstone))

(defn open-mint-token-provider
  "Creates a shared token provider that coalesces /mailbox-credentials mints across rooms."
  ([] (transport/open-mint-token-provider {}))
  ([opts] (transport/open-mint-token-provider opts)))

(defn custom-token-provider
  "Creates a shared token provider wrapping a caller-supplied async fetcher fn."
  [opts]
  (transport/custom-token-provider opts))

(defn fetch-token!
  ([provider base-url] (transport/mbx-provider-token! provider base-url nil))
  ([provider base-url room] (transport/mbx-provider-token! provider base-url room)))

(defn invalidate-token!
  ([provider base-url] (transport/mbx-provider-invalidate! provider base-url nil nil))
  ([provider base-url room] (transport/mbx-provider-invalidate! provider base-url room nil))
  ([provider base-url room failed-token] (transport/mbx-provider-invalidate! provider base-url room failed-token)))

(defn poll-messages!
  "Polls active rotation buckets returning {:messages [envelope ...]} or {:error msg}."
  [mbx]
  (transport/mbx-poll-messages! mbx))

(defn replay!
  "Paged read over a bucket without advancing poll cursors."
  ([mbx] (transport/mbx-replay! mbx {}))
  ([mbx opts] (transport/mbx-replay! mbx opts)))

(defn export-cursors-json [mbx] (transport/mbx-export-cursors-json mbx))
(defn import-cursors-json! [mbx cursors-json] (transport/mbx-import-cursors-json! mbx cursors-json))
(defn set-cursor!
  ([mbx bucket seq-dec] (transport/mbx-set-cursor! mbx bucket seq-dec 0))
  ([mbx bucket seq-dec endpoint-index] (transport/mbx-set-cursor! mbx bucket seq-dec endpoint-index)))
(defn active-buckets
  ([mbx] (transport/mbx-active-buckets mbx nil 0))
  ([mbx now-unix-s] (transport/mbx-active-buckets mbx now-unix-s 0))
  ([mbx now-unix-s endpoint-index] (transport/mbx-active-buckets mbx now-unix-s endpoint-index)))

(defn poll!
  "Polls active rotation buckets. Returns a channel yielding
   {:messages [...]} or {:error msg}."
  [mbx]
  (transport/mbx-poll! mbx))

(defn close!
  "Frees the underlying mailbox engine handle."
  [mbx]
  (transport/mbx-close! mbx))
