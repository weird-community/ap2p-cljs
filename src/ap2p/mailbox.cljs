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

(defn poll!
  "Polls active rotation buckets. Returns a channel yielding
   {:messages [...]} or {:error msg}."
  [mbx]
  (transport/mbx-poll! mbx))

(defn close!
  "Frees the underlying mailbox engine handle."
  [mbx]
  (transport/mbx-close! mbx))
