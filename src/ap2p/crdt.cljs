(ns ap2p.crdt
  "Pure ClojureScript AP2C v1 CRDT sync adapters binding Yjs and Automerge
   documents to AP2P rooms and offline mailboxes."
  (:require [ap2p.impl.crdt :as impl]))

(defn ap2c-frame?
  "Returns true when BYTES begins with the AP2C subprotocol magic."
  [bytes]
  (impl/ap2c-frame? bytes))

(defn encode-frame
  "Encodes a pure AP2C v1 frame map {:engine :kind :doc-id :target-peer? :body}
   into a vector of byte integers."
  [frame]
  (impl/encode-frame frame))

(defn decode-frame
  "Decodes an AP2C v1 frame from a byte vector, returning a pure Clojure map
   or nil on malformed input."
  [bytes]
  (impl/decode-frame bytes))

(defn connect-yjs!
  "Connects a caller-supplied Yjs document and module to :room and/or :mailbox."
  [opts]
  (impl/connect-yjs! opts))

(defn connect-automerge!
  "Connects a caller-supplied Automerge document and module to :room and/or :mailbox."
  [opts]
  (impl/connect-automerge! opts))

(defn automerge-doc
  "Returns the current Automerge document held by PROVIDER."
  [provider]
  (if-let [f (:doc provider)]
    (f)
    (throw (ex-info "operation supported only on Automerge providers" {:engine (:engine provider)}))))

(defn automerge-change!
  "Applies MUTATOR to PROVIDER's Automerge document and propagates updates."
  [provider mutator]
  (if-let [f (:change! provider)]
    (f mutator)
    (throw (ex-info "operation supported only on Automerge providers" {:engine (:engine provider)}))))

(defn set-awareness!
  "Broadcasts ephemeral awareness STATE for an Automerge provider over its room."
  [provider state]
  (if-let [f (:set-awareness! provider)]
    (f state)
    (throw (ex-info "operation supported only on Automerge providers" {:engine (:engine provider)}))))

(defn remote-awareness
  "Returns a map of peer-id to latest awareness state."
  [provider]
  (if-let [f (:remote-awareness provider)]
    (f)
    (throw (ex-info "operation supported only on Automerge providers" {:engine (:engine provider)}))))

(defn flush-mailbox!
  "Flushes pending CRDT updates to the configured mailbox. Returns a core.async channel."
  [provider]
  ((:flush-mailbox! provider)))

(defn sync-mailbox!
  "Polls the configured mailbox and applies unseen CRDT frames. Returns a core.async channel."
  [provider]
  ((:sync-mailbox! provider)))

(defn events-chan
  "Returns the core.async event channel for PROVIDER."
  [provider]
  (:events provider))

(defn close!
  "Stops timers, unsubscribes document/room listeners, and closes channels."
  [provider]
  ((:close! provider)))
