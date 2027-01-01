(ns ap2p.room
  "Idiomatic core.async AP2P room client with trusted-direct privacy by default."
  (:require [ap2p.impl.pins :as pins]
            [ap2p.impl.transport :as transport]))

(defn join
  "Connects to one (:ws-url) or more (:endpoints vector of {:ws-url :host-header
   :origin-header :proxy}) signaling relays and returns a core.async channel
   yielding {:room room} or {:error msg}. Defaults :ip-privacy to :trusted-direct
   with default-deny :allows-direct? (constantly false). Supports optional
   :cover-traffic map merged into :limits."
  [opts]
  (transport/join-room opts))

(defn events-chan
  "Returns the core.async event channel for ROOM."
  [room]
  (:events room))

(defn subscribe!
  "Registers a non-stealing LISTENER-FN for ROOM events and returns an
   unsubscribe function."
  [room listener-fn]
  ((:subscribe! room) listener-fn))

(defn send-msg!
  "Sends an encrypted JSON-compatible message payload to verified peers."
  [room payload]
  ((:send-msg! room) payload))

(defn send-bytes!
  "Sends an encrypted byte vector (auto-chunked when oversized) to verified peers."
  [room bytes]
  ((:send-bytes! room) bytes))

(defn send-msg-to!
  "Sends an encrypted JSON-compatible message exclusively to verified PEER-ID."
  [room peer-id payload]
  ((:send-msg-to! room) peer-id payload))

(defn send-binary-to!
  "Sends an encrypted byte vector exclusively to verified PEER-ID."
  [room peer-id bytes]
  ((:send-binary-to! room) peer-id bytes))

(defn send-blob!
  "Starts a live resumable Merkle-verified AP2F blob transfer to PEER-ID."
  ([room peer-id bytes] (send-blob! room peer-id bytes pins/default-chunk-size))
  ([room peer-id bytes chunk-size]
   (let [sender (pins/make-sender peer-id bytes (or chunk-size pins/default-chunk-size))]
     (send-binary-to! room peer-id (pins/sender-offer-frame sender))
     sender)))

(defn peer-public-keys
  "Returns verified Ed25519 + ML-DSA-65 public keys for PEER-ID, or nil."
  [room peer-id]
  ((:peer-public-keys room) peer-id))

(defn peer-identity
  "Returns {:fingerprint :public-keys :delegation} for PEER-ID, or nil."
  [room peer-id]
  ((:peer-identity room) peer-id))

(defn peer-transport
  "Returns :signaling, :relayed-rtc, :direct-rtc, or nil for PEER-ID."
  [room peer-id]
  ((:peer-transport room) peer-id))

(defn wake!
  "Clears fatal flags, pings live sockets, and immediately reconnects dropped endpoints."
  [room]
  ((:wake! room)))

(defn self-delegation-usable?
  "Returns true if the local identity's delegation (if any) is currently usable."
  [room]
  ((:self-delegation-usable? room)))

(defn trust-direct!
  "Updates per-peer direct P2P trust policy for PEER-ID."
  [room peer-id trusted?]
  ((:trust-direct! room) peer-id trusted?))

(defn send-revocation!
  "Applies and broadcasts a verified revocation tombstone to room peers."
  [room tombstone]
  ((:send-revocation! room) tombstone))

(defn ingest-revocation!
  "Applies a verified revocation tombstone locally without broadcasting."
  [room tombstone]
  ((:ingest-revocation! room) tombstone))

(defn pin-root!
  "Pins a root identity fingerprint hex in the room revocation store."
  [room root-hex]
  ((:pin-root! room) root-hex))

(defn revocations-json
  "Returns the room revocation store JSON (cached snapshot after leave!)."
  [room]
  ((:revocations-json room)))

(defn peer-delegation
  "Returns verified delegation metadata for PEER-ID, or nil."
  [room peer-id]
  ((:peer-delegation room) peer-id))

(defn enable-media!
  "Enables or disables real-time media epoch tracking on ROOM."
  ([room] (enable-media! room true))
  ([room enabled?] ((:enable-media! room) (boolean enabled?))))

(defn send-media-signal!
  "Sends a pairwise encrypted media signaling payload to PEER-ID."
  [room peer-id payload]
  ((:send-media-signal! room) peer-id payload))

(defn media-enabled?
  "Returns true if real-time media epoch tracking is enabled on ROOM."
  [room]
  ((:media-enabled? room)))

(defn rotate-media-epoch!
  "Rotates the local sender key and media epoch without purging prior grace windows."
  [room]
  ((:rotate-media-epoch! room)))

(defn outbound-media-key
  "Returns the local outbound media epoch key handle for ROOM."
  [room]
  ((:outbound-media-key room)))

(defn inbound-media-key
  "Returns the verified inbound media epoch key handle for PEER-ID, or nil."
  [room peer-id]
  ((:inbound-media-key room) peer-id))

(defn peer-media-rtc-policy
  "Returns {:allowed bool :relay-only? bool} for media transport with PEER-ID."
  [room peer-id]
  ((:peer-media-rtc-policy room) peer-id))

(defn peer-safety-number
  "Returns the 60-digit pairwise safety number groups for PEER-ID, or nil."
  [room peer-id]
  ((:peer-safety-number room) peer-id))

(defn media-safety-number
  "Returns the 60-digit group media safety number groups for ROOM, or nil."
  [room]
  ((:media-safety-number room)))

(defn verified-peers
  "Returns a vector of currently verified peer IDs."
  [room]
  ((:verified-peers room)))

(defn peer-allow-direct?
  "Returns true if direct P2P is permitted for PEER-ID."
  [room peer-id]
  ((:peer-allow-direct? room) peer-id))

(defn room-id [room] (:room-id room))
(defn peer-id [room] (:peer-id room))
(defn pubsub-topic [room] (:pubsub-topic room))

(defn leave!
  "Leaves ROOM, closes sockets/channels, and deterministically frees the core handle."
  [room]
  ((:leave! room)))
