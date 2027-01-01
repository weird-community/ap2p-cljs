(ns ap2p.impl.wasm
  "Internal WASM adapter isolating all JS/WASM interop and handle lifetimes.
   Converts all values crossing into public ap2p.* namespaces to pure
   persistent Clojure data structures and redacted opaque handles."
  (:require [clojure.string :as str]))

(def ^:private wasm-mod
  (when (and (exists? js/require) (exists? js/process))
    (js/require "ap2p-wasm-internal")))

(def ^:private initialized? (atom (some? wasm-mod)))
(def ^:private browser-mod (atom nil))

(defn- ^js wm []
  (or wasm-mod @browser-mod
      (throw (ex-info "ap2p-cljs WASM not initialized; call init! first"
                      {:error :not-initialized}))))

(defn init!
  "Initializes the WASM module (synchronous no-op on Node.js; loads web
   binding in browsers)."
  ([] (init! nil))
  ([_opts]
   (if @initialized?
     (js/Promise.resolve true)
     (throw (ex-info "browser WASM loader requires pre-initialized binding"
                     {:error :not-initialized})))))

;; ---------------------------------------------------------------------------
;; Byte & JSON helpers
;; ---------------------------------------------------------------------------

(defn vec->u8
  "Converts a Clojure vector/seq of byte ints (or Uint8Array) to Uint8Array."
  [xs]
  (cond
    (instance? js/Uint8Array xs) xs
    (nil? xs) (js/Uint8Array. 0)
    :else
    (let [arr (js/Uint8Array. (count xs))]
      (loop [i 0 s (seq xs)]
        (when s
          (aset arr i (bit-and 0xff (int (first s))))
          (recur (inc i) (next s))))
      arr)))

(defn u8->vec
  "Converts a Uint8Array/Buffer to a persistent Clojure vector of byte ints."
  [^js u8]
  (if (nil? u8)
    nil
    (let [n (.-length u8)]
      (loop [i 0 out (transient [])]
        (if (< i n)
          (recur (inc i) (conj! out (aget u8 i)))
          (persistent! out))))))

(defn bytes->b64 [xs]
  (let [u8 (vec->u8 xs)]
    (if (exists? js/Buffer)
      (.toString (js/Buffer.from u8) "base64")
      (let [s (loop [i 0 acc ""]
                (if (< i (.-length u8))
                  (recur (inc i) (str acc (js/String.fromCharCode (aget u8 i))))
                  acc))]
        (js/btoa s)))))

(defn b64->vec [s]
  (if (exists? js/Buffer)
    (u8->vec (js/Buffer.from s "base64"))
    (let [bin (js/atob s)
          n (.-length bin)]
      (loop [i 0 out (transient [])]
        (if (< i n)
          (recur (inc i) (conj! out (.charCodeAt bin i)))
          (persistent! out))))))

(defn b64url->vec [s]
  (if (exists? js/Buffer)
    (u8->vec (js/Buffer.from s "base64url"))
    (let [padded (str (str/replace (str/replace s "-" "+") "_" "/")
                      (case (mod (count s) 4) 2 "==" 3 "=" ""))]
      (b64->vec padded))))

(defn hex->vec [s]
  (let [n (count s)]
    (loop [i 0 out (transient [])]
      (if (< i n)
        (recur (+ i 2) (conj! out (js/parseInt (subs s i (+ i 2)) 16)))
        (persistent! out)))))

(defn vec->hex [xs]
  (let [hex "0123456789abcdef"]
    (apply str (map (fn [b]
                      (let [v (bit-and 0xff b)]
                        (str (.charAt hex (unsigned-bit-shift-right v 4))
                             (.charAt hex (bit-and v 0xf)))))
                    xs))))

(defn utf8->vec [s]
  (u8->vec (.encode (js/TextEncoder.) (str s))))

(defn vec->utf8 [xs]
  (.decode (js/TextDecoder.) (vec->u8 xs)))

(defn- kebab-kw [k]
  (keyword (str/replace (name k) "_" "-")))

(defn- snake-str [k]
  (str/replace (name k) "-" "_"))

(defn parse-json-kebab [s]
  (when (some? s)
    (let [conv (fn conv [v]
                 (cond
                   (map? v) (into {} (map (fn [[k x]] [(kebab-kw k) (conv x)]) v))
                   (vector? v) (mapv conv v)
                   :else v))]
      (conv (js->clj (.parse js/JSON s))))))

(defn parse-json-raw [s]
  (when (some? s)
    (js->clj (.parse js/JSON s))))

(defn json-str [v]
  (let [prep (fn prep [x]
               (cond
                 (keyword? x) (snake-str x)
                 (map? x) (into {} (map (fn [[k val]] [(if (keyword? k) (snake-str k) (str k)) (prep val)]) x))
                 (sequential? x) (mapv prep x)
                 :else x))]
    (.stringify js/JSON (clj->js (prep v)))))

;; ---------------------------------------------------------------------------
;; Opaque redacted handles with deterministic idempotent .free()
;; ---------------------------------------------------------------------------

(defprotocol Closeable
  (-close! [this])
  (-closed? [this]))

(defn- ^js ensure-open! [kind closed-atom ^js raw]
  (when @closed-atom
    (throw (ex-info (str kind " is closed") {:error :closed :kind kind})))
  raw)

(defn- make-free! [closed-atom ^js raw]
  (fn []
    (when (compare-and-set! closed-atom false true)
      (.free raw))
    nil))

(deftype OpaqueHandle [kind ^js raw closed-atom]
  Closeable
  (-close! [_] (when (compare-and-set! closed-atom false true) (.free raw)) nil)
  (-closed? [_] @closed-atom)
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer (str "#<ap2p/" (name kind) " <redacted>>")))
  Object
  (toString [_]
    (str "#<ap2p/" (name kind) " <redacted>>")))

(defn wrap-handle [kind raw]
  (OpaqueHandle. kind raw (atom false)))

(defn ^js unwrap-handle [kind h]
  (when-not (instance? OpaqueHandle h)
    (throw (ex-info (str "expected " kind " handle") {:error :invalid-handle :kind kind})))
  (ensure-open! kind (.-closed_atom ^OpaqueHandle h) (.-raw ^OpaqueHandle h)))

(defn ^js consume-handle! [kind h]
  (let [raw (unwrap-handle kind h)]
    (reset! (.-closed_atom ^OpaqueHandle h) true)
    raw))

(defn close! [h]
  (when (satisfies? Closeable h)
    (-close! h)))

(defn closed? [h]
  (if (satisfies? Closeable h) (-closed? h) false))

;; ---------------------------------------------------------------------------
;; Namespace config & secrets
;; ---------------------------------------------------------------------------

(defn namespace-config
  ([ns-str] (namespace-config ns-str {}))
  ([ns-str {:keys [channel-label storage-prefix]}]
   (let [^js W (.-WasmNamespaceConfig (wm))]
     (wrap-handle :config (W. ns-str channel-label storage-prefix)))))

(defn config-info [cfg-h]
  (let [raw (unwrap-handle :config cfg-h)]
    {:namespace (.namespace raw)
     :channel-label (.channel_label raw)
     :storage-prefix (.storage_prefix raw)}))

(defn generate-secret []
  (wrap-handle :secret (.generate (.-WasmRoomSecret (wm)))))

(defn secret-from-bytes [bs]
  (wrap-handle :secret (.from_bytes (.-WasmRoomSecret (wm)) (vec->u8 bs))))

(defn secret-from-b64url [s]
  (wrap-handle :secret (.from_b64url (.-WasmRoomSecret (wm)) s)))

(defn secret->b64url [h]
  (.to_b64url (unwrap-handle :secret h)))

(defn secret->bytes [h]
  (u8->vec (.as_bytes (unwrap-handle :secret h))))

(defn generate-peer-id [] (.wasm_generate_peer_id (wm)))
(defn valid-peer-id? [s] (boolean (.wasm_is_valid_peer_id (wm) s)))

;; ---------------------------------------------------------------------------
;; Identity & invites
;; ---------------------------------------------------------------------------

(defn emoji-table []
  (parse-json-raw (.wasm_emoji64_json (wm))))

(defn generate-identity [cfg-h]
  (wrap-handle :identity (.generate (.-WasmHybridIdentity (wm)) (unwrap-handle :config cfg-h))))

(defn identity-from-seed [seed-bytes cfg-h]
  (wrap-handle :identity (.from_seed (.-WasmHybridIdentity (wm)) (vec->u8 seed-bytes) (unwrap-handle :config cfg-h))))

(defn identity-from-b64url [seed-b64 cfg-h]
  (wrap-handle :identity (.from_seed_b64url (.-WasmHybridIdentity (wm)) seed-b64 (unwrap-handle :config cfg-h))))

(defn identity-from-key-seeds [ed-seed mldsa-seed]
  (let [ed-u8 (js/Uint8Array. (vec->u8 ed-seed))
        ml-u8 (js/Uint8Array. (vec->u8 mldsa-seed))]
    (try
      (wrap-handle :identity (.from_key_seeds (.-WasmHybridIdentity (wm)) ed-u8 ml-u8))
      (finally
        (.fill ed-u8 0)
        (.fill ml-u8 0)))))

(defn identity-from-key-seeds-b64url [ed-b64 mldsa-b64]
  (wrap-handle :identity (.from_key_seeds_b64url (.-WasmHybridIdentity (wm)) (str ed-b64) (str mldsa-b64))))

(defn identity-ed-pub [id-h]
  (u8->vec (.ed_pub (unwrap-handle :identity id-h))))

(defn identity-mldsa-pub [id-h]
  (u8->vec (.mldsa_pub (unwrap-handle :identity id-h))))

(defn identity-fingerprint [id-h]
  (parse-json-kebab (.fingerprint_json (unwrap-handle :identity id-h))))

(defn identity-effective-fingerprint [id-h]
  (parse-json-kebab (.effective_fingerprint_json (unwrap-handle :identity id-h))))

(defn identity-delegation [id-h]
  (parse-json-raw (.delegation_json (unwrap-handle :identity id-h))))

(defn identity-with-delegation [id-h cfg-h cert]
  (wrap-handle :identity (.with_delegation_json (unwrap-handle :identity id-h)
                                                (unwrap-handle :config cfg-h)
                                                (json-str cert))))

(defn identity-create-device-link-request [id-h cfg-h device-label]
  (parse-json-raw (.create_device_link_request_json (unwrap-handle :identity id-h)
                                                    (unwrap-handle :config cfg-h)
                                                    (str device-label))))

(defn identity-issue-delegation-cert [id-h cfg-h req serial issued-at expires-at capabilities]
  (parse-json-raw (.issue_delegation_cert_json (unwrap-handle :identity id-h)
                                               (unwrap-handle :config cfg-h)
                                               (json-str req)
                                               serial issued-at expires-at capabilities)))

(defn identity-issue-revocation-tombstone
  [id-h cfg-h rev-seq issued-at min-valid-serial {:keys [revoked-device-hex revoked-serial]}]
  (parse-json-raw (.issue_revocation_tombstone_json (unwrap-handle :identity id-h)
                                                    (unwrap-handle :config cfg-h)
                                                    rev-seq issued-at
                                                    revoked-device-hex
                                                    revoked-serial
                                                    min-valid-serial)))

(defn make-revocation-store []
  (let [^js W (.-WasmRevocationStore (wm))]
    (wrap-handle :revocation-store (W.))))

(defn revocation-store-from-json [cfg-h s]
  (wrap-handle :revocation-store (.from_json (.-WasmRevocationStore (wm)) (unwrap-handle :config cfg-h) s)))

(defn revocation-store->json [rs-h]
  (.to_json (unwrap-handle :revocation-store rs-h)))

(defn revocation-pin-root! [rs-h root-hex]
  (.pin_root (unwrap-handle :revocation-store rs-h) root-hex)
  nil)

(defn revocation-unpin-root! [rs-h root-hex]
  (.unpin_root (unwrap-handle :revocation-store rs-h) root-hex)
  nil)

(defn revocation-pinned? [rs-h root-hex]
  (boolean (.is_pinned (unwrap-handle :revocation-store rs-h) root-hex)))

(defn revocation-ingest! [rs-h cfg-h tombstone]
  (boolean (.ingest_json (unwrap-handle :revocation-store rs-h)
                         (unwrap-handle :config cfg-h)
                         (json-str tombstone))))

(defn revocation-ingest-tracked! [rs-h cfg-h tombstone]
  (boolean (.ingest_tracked_json (unwrap-handle :revocation-store rs-h)
                                 (unwrap-handle :config cfg-h)
                                 (json-str tombstone))))

(defn revocation-observe-root! [rs-h root-hex]
  (.observe_root (unwrap-handle :revocation-store rs-h) root-hex)
  nil)

(defn revocation-cert-revoked? [rs-h cfg-h cert]
  (boolean (.is_cert_revoked_json (unwrap-handle :revocation-store rs-h)
                                  (unwrap-handle :config cfg-h)
                                  (json-str cert))))

(defn revocation-generation [rs-h]
  (.generation (unwrap-handle :revocation-store rs-h)))

(defn revocation-min-valid-serial [rs-h root-hex]
  (.min_valid_serial (unwrap-handle :revocation-store rs-h) root-hex))

(defn pairing-safety-number [cfg-h root-ed-pub root-mldsa-pub req]
  (parse-json-raw (.wasm_pairing_safety_number_json (wm)
                                                    (unwrap-handle :config cfg-h)
                                                    (vec->u8 root-ed-pub)
                                                    (vec->u8 root-mldsa-pub)
                                                    (json-str req))))

(defn verify-delegation-cert
  ([cfg-h cert required-cap] (verify-delegation-cert cfg-h cert required-cap nil))
  ([cfg-h cert required-cap {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))]
     (parse-json-kebab
      (if revocations
        (.wasm_verify_delegation_cert_with_revocations_json (wm)
                                                            (unwrap-handle :config cfg-h)
                                                            (json-str cert)
                                                            required-cap
                                                            eff-now
                                                            (unwrap-handle :revocation-store revocations))
        (.wasm_verify_delegation_cert_json (wm)
                                           (unwrap-handle :config cfg-h)
                                           (json-str cert)
                                           required-cap
                                           eff-now))))))

(defn verify-revocation-tombstone [cfg-h tombstone]
  (parse-json-kebab (.wasm_verify_revocation_tombstone_json (wm)
                                                            (unwrap-handle :config cfg-h)
                                                            (json-str tombstone))))

(defn identity-assert-for-room [id-h cfg-h room-id peer-id rk-b64url]
  (parse-json-raw (.assert_for_room (unwrap-handle :identity id-h) (unwrap-handle :config cfg-h) room-id peer-id rk-b64url)))

(defn verify-identity-assertion-at
  ([cfg-h room-id peer-id rk-b64url assertion]
   (verify-identity-assertion-at cfg-h room-id peer-id rk-b64url assertion nil))
  ([cfg-h room-id peer-id rk-b64url assertion {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))]
     (parse-json-kebab
      (if revocations
        (.wasm_verify_identity_assertion_with_revocations_json (wm)
                                                               (unwrap-handle :config cfg-h)
                                                               room-id
                                                               peer-id
                                                               rk-b64url
                                                               (json-str assertion)
                                                               eff-now
                                                               (unwrap-handle :revocation-store revocations))
        (.wasm_verify_identity_assertion_at_json (wm)
                                                 (unwrap-handle :config cfg-h)
                                                 room-id
                                                 peer-id
                                                 rk-b64url
                                                 (json-str assertion)
                                                 eff-now))))))

(defn verify-identity-assertion [cfg-h room-id peer-id rk-b64url assertion]
  (:identity (verify-identity-assertion-at cfg-h room-id peer-id rk-b64url assertion nil)))

(defn encode-invite-fragment [sec-h param]
  (.wasm_encode_invite_fragment (wm) (unwrap-handle :secret sec-h) param))

(defn encode-multi-invite-fragment [sec-h endpoints param]
  (.wasm_encode_multi_invite_fragment (wm)
                                      (unwrap-handle :secret sec-h)
                                      (json-str (vec (or endpoints [])))
                                      param))

(defn parse-invite-fragment [fragment param]
  (when-let [raw (.wasm_parse_invite_fragment (wm) fragment param)]
    (wrap-handle :secret raw)))

(defn parse-multi-invite-fragment [fragment param]
  (when-let [^js data (.wasm_parse_multi_invite_fragment (wm) fragment param)]
    (try
      {:secret (wrap-handle :secret (.take_secret data))
       :endpoints (vec (parse-json-raw (.endpoints_json data)))}
      (finally
        (.free data)))))

(defn scrub-url [url]
  (.wasm_scrubbed_url_without_fragment (wm) url))

;; ---------------------------------------------------------------------------
;; Sessions & sealed state
;; ---------------------------------------------------------------------------

(defn generate-bundle []
  (wrap-handle :private-bundle (.generate (.-WasmPrivateBundle (wm)))))

(defn bundle-from-seeds [kx xw mk]
  (wrap-handle :private-bundle (.from_seeds (.-WasmPrivateBundle (wm)) (vec->u8 kx) (vec->u8 xw) (vec->u8 mk))))

(defn sign-bundle [bundle-h id-h cfg-h]
  (parse-json-raw (.sign_with_identity (unwrap-handle :private-bundle bundle-h)
                                       (unwrap-handle :identity id-h)
                                       (unwrap-handle :config cfg-h))))

(defn public-bundle [bundle-h bundle-id]
  (parse-json-raw (.public_bundle_json (unwrap-handle :private-bundle bundle-h)
                                       (when bundle-id (json-str bundle-id)))))

(defn public-bundle->b64url [bundle-h bundle-id]
  (.public_bundle_b64url (unwrap-handle :private-bundle bundle-h)
                         (when bundle-id (json-str bundle-id))))

(defn public-bundle-from-b64url [s]
  (parse-json-raw (.wasm_parse_public_bundle_b64url (wm) s)))

(defn make-guard []
  (let [^js W (.-WasmSealedStateGuard (wm))]
    (wrap-handle :guard (W.))))

(defn guard-for-slot [slot]
  (wrap-handle :guard (.for_slot (.-WasmSealedStateGuard (wm)) (str slot))))

(defn guard-set-slot! [g-h slot]
  (.set_slot (unwrap-handle :guard g-h) (str slot))
  nil)

(defn guard-slot [g-h]
  (.slot (unwrap-handle :guard g-h)))

(defn guard-with-expected [generation save-token-bytes]
  (wrap-handle :guard (.with_expected (.-WasmSealedStateGuard (wm)) (js/BigInt generation) (vec->u8 save-token-bytes))))

(defn guard-info [g-h]
  (let [raw (unwrap-handle :guard g-h)
        g (.last_generation raw)
        t (.last_save_token raw)]
    {:generation (when (some? g) (js/Number g))
     :save-token (when (some? t) (u8->vec t))}))

(defonce ^:private session-revocations (js/WeakMap.))

(defn- bind-session-revocations! [sh rev-h]
  (when (and sh rev-h)
    (.set session-revocations (unwrap-handle :session sh) rev-h))
  sh)

(defn- lookup-session-revocations [s-h override]
  (or override (.get session-revocations (unwrap-handle :session s-h))))

(defn session-begin
  ([cfg-h me-h their-bundle context my-id]
   (session-begin cfg-h me-h their-bundle context my-id nil))
  ([cfg-h me-h their-bundle context my-id {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))
         sh (wrap-handle :session
                         (if revocations
                           (.begin_with_revocations (.-WasmSession (wm))
                                                    (unwrap-handle :config cfg-h)
                                                    (unwrap-handle :private-bundle me-h)
                                                    (when my-id (json-str my-id))
                                                    (json-str their-bundle)
                                                    context
                                                    eff-now
                                                    (unwrap-handle :revocation-store revocations))
                           (.begin_at (.-WasmSession (wm))
                                      (unwrap-handle :config cfg-h)
                                      (unwrap-handle :private-bundle me-h)
                                      (when my-id (json-str my-id))
                                      (json-str their-bundle)
                                      context
                                      eff-now)))]
     (bind-session-revocations! sh revocations))))

(defn session-accept
  ([cfg-h me-h envelope-bytes context my-id]
   (session-accept cfg-h me-h envelope-bytes context my-id nil))
  ([cfg-h me-h envelope-bytes context my-id {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))]
     (when-let [^js res (if revocations
                      (.accept_with_revocations (.-WasmSession (wm))
                                                (unwrap-handle :config cfg-h)
                                                (unwrap-handle :private-bundle me-h)
                                                (when my-id (json-str my-id))
                                                (vec->u8 envelope-bytes)
                                                context
                                                eff-now
                                                (unwrap-handle :revocation-store revocations))
                      (.accept_at (.-WasmSession (wm))
                                  (unwrap-handle :config cfg-h)
                                  (unwrap-handle :private-bundle me-h)
                                  (when my-id (json-str my-id))
                                  (vec->u8 envelope-bytes)
                                  context
                                  eff-now))]
       (let [pt (u8->vec (.take_plaintext res))
             sh (bind-session-revocations! (wrap-handle :session (.take_session res)) revocations)]
         (.free res)
         {:session sh :plaintext pt})))))

(defn session-prepare-responder-turn! [s-h]
  (.prepare_responder_turn (unwrap-handle :session s-h))
  nil)

(defn session-can-seal? [s-h]
  (boolean (.can_seal (unwrap-handle :session s-h))))

(defn session-seal! [s-h plaintext-bytes {:keys [their-bundle context now-unix-s revocations]}]
  (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))
        eff-rev (lookup-session-revocations s-h revocations)]
    (u8->vec
     (if eff-rev
       (.seal_with_revocations (unwrap-handle :session s-h)
                               (when their-bundle (json-str their-bundle))
                               context
                               (vec->u8 plaintext-bytes)
                               eff-now
                               (unwrap-handle :revocation-store eff-rev))
       (.seal_at (unwrap-handle :session s-h)
                 (when their-bundle (json-str their-bundle))
                 context
                 (vec->u8 plaintext-bytes)
                 eff-now)))))

(defn session-open!
  ([s-h envelope-bytes] (session-open! s-h envelope-bytes nil))
  ([s-h envelope-bytes {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))
         eff-rev (lookup-session-revocations s-h revocations)
         raw-str (if eff-rev
                   (.open_with_revocations_json (unwrap-handle :session s-h)
                                                (vec->u8 envelope-bytes)
                                                eff-now
                                                (unwrap-handle :revocation-store eff-rev))
                   (.open_at_json (unwrap-handle :session s-h)
                                  (vec->u8 envelope-bytes)
                                  eff-now))
         res (parse-json-raw raw-str)]
     (case (get res "status")
       "opened" {:status :opened :plaintext (b64->vec (get res "plaintext_b64"))}
       "again" {:status :again}
       {:status :drop}))))

(defn session-peer-delegation-valid?
  ([s-h] (session-peer-delegation-valid? s-h nil))
  ([s-h {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))
         eff-rev (lookup-session-revocations s-h revocations)]
     (boolean
      (if eff-rev
        (.peer_delegation_valid_with_revocations (unwrap-handle :session s-h)
                                                 eff-now
                                                 (unwrap-handle :revocation-store eff-rev))
        (.peer_delegation_valid (unwrap-handle :session s-h) eff-now))))))

(defn session-matches-header-tag? [s-h envelope-bytes]
  (boolean (.matches_header_tag (unwrap-handle :session s-h) (vec->u8 envelope-bytes))))

(defn session-safety-number [s-h]
  (.safety_number (unwrap-handle :session s-h)))

(defn session-safety-number-groups [s-h]
  (parse-json-raw (.safety_number_json (unwrap-handle :session s-h))))

(defn session-hash-hex [s-h]
  (vec->hex (b64->vec (.session_hash_b64 (unwrap-handle :session s-h)))))

(defn session-peer-identity [s-h]
  (parse-json-kebab (.peer_identity_json (unwrap-handle :session s-h))))

(defn session-peer-delegation [s-h]
  (parse-json-kebab (.peer_delegation_json (unwrap-handle :session s-h))))

(defn session-export-sealed! [s-h storage-key-bytes guard-h]
  (let [dto (parse-json-raw (.export_sealed_json (unwrap-handle :session s-h)
                                                 (vec->u8 storage-key-bytes)
                                                 (unwrap-handle :guard guard-h)))]
    {:blob (b64->vec (get dto "blob_b64"))
     :generation (js/Number (get dto "generation"))
     :save-token (b64->vec (get dto "save_token_b64"))}))

(defn session-import-sealed
  ([cfg-h storage-key-bytes blob-bytes expected-guard-h]
   (session-import-sealed cfg-h storage-key-bytes blob-bytes expected-guard-h nil))
  ([cfg-h storage-key-bytes blob-bytes expected-guard-h {:keys [now-unix-s revocations]}]
   (let [eff-now (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))
         ^js res (if revocations
               (.import_sealed_with_revocations (.-WasmSession (wm))
                                                (unwrap-handle :config cfg-h)
                                                (vec->u8 storage-key-bytes)
                                                (vec->u8 blob-bytes)
                                                (unwrap-handle :guard expected-guard-h)
                                                eff-now
                                                (unwrap-handle :revocation-store revocations))
               (.import_sealed_at (.-WasmSession (wm))
                                  (unwrap-handle :config cfg-h)
                                  (vec->u8 storage-key-bytes)
                                  (vec->u8 blob-bytes)
                                  (unwrap-handle :guard expected-guard-h)
                                  eff-now))
         sh (bind-session-revocations! (wrap-handle :session (.take_session res)) revocations)
         gh (wrap-handle :guard (.take_guard res))]
     (.free res)
     {:session sh :guard gh})))

;; ---------------------------------------------------------------------------
;; Engines (Mailbox & Room)
;; ---------------------------------------------------------------------------

(defn make-mailbox-engine [cfg-h sec-h rotation]
  (let [mode (name (or (:mode rotation) :daily-utc))
        mode-str (str/replace mode "-" "_")
        lookback (if (= mode-str "daily_utc") (or (:lookback-days rotation) 7) 0)
        ^js W (.-WasmMailboxEngine (wm))]
    (wrap-handle :mailbox-engine (W. (unwrap-handle :config cfg-h) (unwrap-handle :secret sec-h) mode-str lookback))))

(defn mbx-build-deposit [mbx-h now-s inner-json]
  (let [dto (parse-json-raw (.build_deposit_json (unwrap-handle :mailbox-engine mbx-h) now-s inner-json))]
    {:bucket (get dto "bucket")
     :mailbox-room-id (get dto "mailbox_room_id")
     :blob (b64->vec (get dto "blob_b64"))}))

(defn mbx-poll-targets [mbx-h now-s]
  (mapv (fn [t] {:bucket (get t "bucket")
                 :mailbox-room-id (get t "mailbox_room_id")
                 :after-seq (get t "after_seq")})
        (parse-json-raw (.poll_targets_json (unwrap-handle :mailbox-engine mbx-h) now-s))))

(defn mbx-poll-targets-for [mbx-h endpoint-id now-s]
  (mapv (fn [t] {:bucket (get t "bucket")
                 :mailbox-room-id (get t "mailbox_room_id")
                 :after-seq (get t "after_seq")})
        (parse-json-raw (.poll_targets_for_json (unwrap-handle :mailbox-engine mbx-h) (str endpoint-id) now-s))))

(defn mbx-ingest-polled [mbx-h bucket oldest-seq items]
  (let [payload (json-str (mapv (fn [{:keys [seq payload]}]
                                  {"seq" seq "payload_b64" (bytes->b64 payload)})
                                items))]
    (parse-json-raw (.ingest_polled_json (unwrap-handle :mailbox-engine mbx-h) bucket oldest-seq payload))))

(defn mbx-ingest-polled-for [mbx-h endpoint-id bucket oldest-seq items]
  (let [payload (json-str (mapv (fn [{:keys [seq payload]}]
                                  {"seq" seq "payload_b64" (bytes->b64 payload)})
                                items))]
    (parse-json-raw (.ingest_polled_for_json (unwrap-handle :mailbox-engine mbx-h) (str endpoint-id) bucket oldest-seq payload))))

(defn mbx-ingest-polled-items-for [mbx-h endpoint-id bucket oldest-seq items]
  (let [payload (json-str (mapv (fn [{:keys [seq payload]}]
                                  {"seq" seq "payload_b64" (bytes->b64 payload)})
                                items))]
    (mapv (fn [it]
            {:bucket (get it "bucket")
             :seq (get it "seq")
             :value (get it "value")})
          (parse-json-raw (.ingest_polled_items_for_json (unwrap-handle :mailbox-engine mbx-h) (str endpoint-id) bucket oldest-seq payload)))))

(defn mbx-open-blob-in-bucket [mbx-h bucket blob]
  (when-let [s (.open_blob_in_bucket_json (unwrap-handle :mailbox-engine mbx-h) bucket (vec->u8 blob))]
    (parse-json-raw s)))

(defn mbx-set-cursor-for! [mbx-h endpoint-id bucket seq-dec]
  (.set_cursor_for (unwrap-handle :mailbox-engine mbx-h) (str endpoint-id) bucket (str seq-dec))
  nil)

(defn mbx-export-cursors-json [mbx-h]
  (.export_cursors_json (unwrap-handle :mailbox-engine mbx-h)))

(defn mbx-import-cursors-json! [mbx-h cursors-json]
  (.import_cursors_json (unwrap-handle :mailbox-engine mbx-h) (str cursors-json))
  nil)

(defn- normalize-limits-value [v]
  (cond
    (keyword? v) (str/replace (name v) "-" "_")
    (map? v) (into {} (map (fn [[k x]] [(str/replace (name k) "-" "_") (normalize-limits-value x)]) v))
    (sequential? v) (mapv normalize-limits-value v)
    :else v))

(defn make-room-engine
  ([cfg-h sec-h self-peer-id id-h ip-privacy has-turn? limits now-ms]
   (make-room-engine cfg-h sec-h self-peer-id id-h ip-privacy has-turn? limits nil now-ms))
  ([cfg-h sec-h self-peer-id id-h ip-privacy has-turn? limits cover-traffic now-ms]
   (let [^js W (.-WasmRoomEngine (wm))
         id-raw (when id-h (.clone_handle (unwrap-handle :identity id-h)))
         privacy-str (str/replace (name (or ip-privacy :trusted-direct)) "-" "_")
         merged-limits (when (or limits cover-traffic)
                         (let [base (if limits (normalize-limits-value limits) {})]
                           (if cover-traffic
                             (let [ct (normalize-limits-value cover-traffic)
                                   existing (let [e (get base "cover_traffic")] (if (map? e) e {}))
                                   next-ct (cond-> (merge existing ct)
                                             (not (contains? (merge existing ct) "enabled"))
                                             (assoc "enabled" true))]
                               (assoc base "cover_traffic" next-ct))
                             base)))
         lim-str (when merged-limits (json-str merged-limits))]
     (wrap-handle :room-engine
                  (W. (unwrap-handle :config cfg-h)
                      (unwrap-handle :secret sec-h)
                      self-peer-id
                      id-raw
                      privacy-str
                      (boolean has-turn?)
                      lim-str
                      now-ms)))))

(defn room-engine-id [re-h] (.room_id (unwrap-handle :room-engine re-h)))
(defn room-engine-pubsub [re-h] (.pubsub_topic (unwrap-handle :room-engine re-h)))
(defn room-engine-peer-id [re-h] (.self_peer_id (unwrap-handle :room-engine re-h)))
(defn room-engine-verified [re-h] (parse-json-raw (.verified_peers_json (unwrap-handle :room-engine re-h))))
(defn room-engine-allow-direct? [re-h pid] (boolean (.peer_allow_direct (unwrap-handle :room-engine re-h) pid)))
(defn room-engine-peer-delegation [re-h pid] (parse-json-kebab (.peer_delegation_json (unwrap-handle :room-engine re-h) pid)))
(defn room-engine-peer-public-keys [re-h pid]
  (when-let [s (.peer_public_keys_json (unwrap-handle :room-engine re-h) pid)]
    (let [m (parse-json-raw s)
          ed-b64 (get m "ed_pub")
          ml-b64 (get m "mldsa_pub")
          red-b64 (get m "root_ed_pub")
          rml-b64 (get m "root_mldsa_pub")
          ed (when ed-b64 (b64url->vec ed-b64))
          ml (when ml-b64 (b64url->vec ml-b64))
          red (when red-b64 (b64url->vec red-b64))
          rml (when rml-b64 (b64url->vec rml-b64))]
      (when (and ed ml)
        {:ed25519 ed
         :mldsa65 ml
         :root-ed25519 red
         :root-mldsa65 rml
         :ed25519-b64url ed-b64
         :mldsa65-b64url ml-b64
         :root-ed25519-b64url red-b64
         :root-mldsa65-b64url rml-b64
         :effective-ed25519 (or red ed)
         :effective-mldsa65 (or rml ml)}))))
(defn room-engine-peer-transport [re-h pid]
  (when-let [s (.peer_transport (unwrap-handle :room-engine re-h) pid)]
    (kebab-kw s)))
(defn room-engine-self-delegation-usable? [re-h now-ms] (boolean (.self_delegation_usable (unwrap-handle :room-engine re-h) now-ms)))
(defn room-engine-pin-root! [re-h root-hex] (.pin_root (unwrap-handle :room-engine re-h) root-hex) nil)
(defn room-engine-revocations-json [re-h] (.revocations_json (unwrap-handle :room-engine re-h)))
(defn room-engine-export-revocations! [re-h rs-h]
  (.export_revocations_into (unwrap-handle :room-engine re-h) (unwrap-handle :revocation-store rs-h))
  nil)
(defn- parse-room-cmds [raw-json]
  (let [raw-cmds (parse-json-raw raw-json)]
    (mapv (fn [c]
            (into {}
                  (map (fn [[k v]]
                         (let [kw (kebab-kw k)]
                           (cond
                             (and (or (= kw :identity) (= kw :root)) (map? v))
                             [kw {:hex (get v "hex") :emoji (get v "emoji")}]
                             (and (= kw :delegation) (map? v))
                             [kw (parse-json-kebab (.stringify js/JSON (clj->js v)))]
                             (and (= kw :type) (string? v)) [kw (kebab-kw v)]
                             :else [kw v]))))
                  c))
          raw-cmds)))
(defn room-engine-import-revocations-store! [re-h now-ms rs-h]
  (parse-room-cmds (.import_revocations_store (unwrap-handle :room-engine re-h) now-ms (unwrap-handle :revocation-store rs-h))))
(defn room-engine-sync-from-revocations! [re-h now-ms rs-h]
  (parse-room-cmds (.sync_from_revocations_json (unwrap-handle :room-engine re-h) now-ms (unwrap-handle :revocation-store rs-h))))
(defn room-engine-tick-ms [re-h] (max 50 (.recommended_tick_ms (unwrap-handle :room-engine re-h))))

(defn room-engine-enable-media! [re-h now-ms enabled?]
  (parse-room-cmds (.enable_media (unwrap-handle :room-engine re-h) now-ms (boolean enabled?))))
(defn room-engine-send-media-signal! [re-h now-ms to payload-json]
  (parse-room-cmds (.send_media_signal_json (unwrap-handle :room-engine re-h) now-ms to payload-json)))
(defn room-engine-media-enabled? [re-h]
  (boolean (.media_enabled (unwrap-handle :room-engine re-h))))
(defn room-engine-rotate-media-epoch! [re-h now-ms]
  (parse-room-cmds (.rotate_media_epoch_json (unwrap-handle :room-engine re-h) now-ms)))
(defn room-engine-outbound-media-key [re-h now-ms]
  (wrap-handle :media-key (.outbound_media_key (unwrap-handle :room-engine re-h) now-ms)))
(defn room-engine-inbound-media-key [re-h pid now-ms]
  (when-let [k (.inbound_media_key (unwrap-handle :room-engine re-h) pid now-ms)]
    (wrap-handle :media-key k)))
(defn room-engine-peer-media-rtc-policy [re-h pid now-ms]
  (let [m (parse-json-raw (.peer_media_rtc_policy_json (unwrap-handle :room-engine re-h) pid now-ms))]
    {:allowed (boolean (get m "allowed"))
     :relay-only? (boolean (get m "relay_only"))}))
(defn room-engine-peer-safety-number [re-h pid now-ms]
  (when-let [s (.peer_safety_number_json (unwrap-handle :room-engine re-h) pid now-ms)]
    (vec (parse-json-raw s))))
(defn room-engine-media-safety-number [re-h now-ms]
  (when-let [s (.media_safety_number_json (unwrap-handle :room-engine re-h) now-ms)]
    (vec (parse-json-raw s))))

(defn room-engine-handle! [re-h now-ms input-map]
  (parse-room-cmds (.handle_input_json (unwrap-handle :room-engine re-h) now-ms (json-str input-map))))

(defn room-engine-drain-pending-commands! [re-h]
  (parse-room-cmds (.drain_pending_commands_json (unwrap-handle :room-engine re-h))))

(defn room-engine-send-json-to! [re-h now-ms to payload]
  (parse-room-cmds (.send_json_to_json (unwrap-handle :room-engine re-h) now-ms to (json-str payload))))

(defn room-engine-send-binary-to! [re-h now-ms to bytes]
  (parse-room-cmds (.send_binary_to_json (unwrap-handle :room-engine re-h) now-ms to (vec->u8 bytes))))

;; ---------------------------------------------------------------------------
;; Low-level primitives for golden vector verification
;; ---------------------------------------------------------------------------

(defn xwing-public [seed] (u8->vec (.wasm_xwing_public (wm) (vec->u8 seed))))
(defn xwing-decaps [seed ct] (u8->vec (.wasm_xwing_decaps (wm) (vec->u8 seed) (vec->u8 ct))))
(defn mlkem1024-public [seed] (u8->vec (.wasm_mlkem1024_public (wm) (vec->u8 seed))))
(defn mlkem1024-decaps [seed ct] (u8->vec (.wasm_mlkem1024_decaps (wm) (vec->u8 seed) (vec->u8 ct))))
(defn pad [data] (u8->vec (.wasm_pad (wm) (vec->u8 data))))
(defn unpad [data] (u8->vec (.wasm_unpad (wm) (vec->u8 data))))
(defn padded-length [n] (.wasm_padded_length (wm) n))
(defn derive-room-id [sec-h cfg-h] (.wasm_derive_room_id (wm) (unwrap-handle :secret sec-h) (unwrap-handle :config cfg-h)))
(defn derive-sig-key [sec-h cfg-h peer-id] (u8->vec (.wasm_derive_sig_key (wm) (unwrap-handle :secret sec-h) (unwrap-handle :config cfg-h) peer-id)))
(defn derive-pubsub-topic [sec-h cfg-h] (.wasm_derive_pubsub_topic (wm) (unwrap-handle :secret sec-h) (unwrap-handle :config cfg-h)))
(defn derive-mailbox-room-id [sec-h cfg-h bucket] (.wasm_derive_mailbox_room_id (wm) (unwrap-handle :secret sec-h) (unwrap-handle :config cfg-h) bucket))
(defn derive-mailbox-key [sec-h cfg-h bucket] (u8->vec (.wasm_derive_mailbox_key (wm) (unwrap-handle :secret sec-h) (unwrap-handle :config cfg-h) bucket)))
(defn mailbox-bucket-for-write [unix-s mode lookback] (.wasm_mailbox_bucket_for_write (wm) unix-s mode lookback))
(defn mailbox-buckets-for-read [unix-s mode lookback] (parse-json-raw (.wasm_mailbox_buckets_for_read_json (wm) unix-s mode lookback)))
(defn seal-mailbox-blob [cfg-h mbx-id k-mbx iv inner-json] (u8->vec (.wasm_seal_mailbox_blob (wm) (unwrap-handle :config cfg-h) mbx-id (vec->u8 k-mbx) (vec->u8 iv) inner-json)))
(defn open-mailbox-blob [cfg-h mbx-id k-mbx blob depth] (.wasm_open_mailbox_blob (wm) (unwrap-handle :config cfg-h) mbx-id (vec->u8 k-mbx) (vec->u8 blob) depth))
(defn make-replay-window [] (let [^js W (.-WasmReplayWindow (wm))] (wrap-handle :replay (W.))))
(defn replay-open-control [rw-h cfg-h room-id from to k-sig env-json depth] (.open_control (unwrap-handle :replay rw-h) (unwrap-handle :config cfg-h) room-id from to (vec->u8 k-sig) env-json depth))
(defn kem-from-seed [seed] (wrap-handle :kem (.from_seed (.-WasmEphemeralRoomKem (wm)) (vec->u8 seed))))
(defn unwrap-skey [cfg-h room-id from to kem-h skey-map]
  (when-let [r (.unwrap_skey (.-WasmInboundSenderKey (wm)) (unwrap-handle :config cfg-h) room-id from to (unwrap-handle :kem kem-h) (json-str skey-map))]
    (wrap-handle :skey-in r)))
(defn skey-open-json [sk-h cfg-h room-id from env-json]
  (when-let [u8 (.open_data_json (unwrap-handle :skey-in sk-h) (unwrap-handle :config cfg-h) room-id from env-json)]
    (vec->utf8 (u8->vec u8))))
(defn skey-open-binary [sk-h cfg-h room-id from frame]
  (when-let [u8 (.open_data_binary (unwrap-handle :skey-in sk-h) (unwrap-handle :config cfg-h) room-id from (vec->u8 frame))]
    (u8->vec u8)))
(defn split-chunks [enc payload slice-size] (parse-json-raw (.wasm_split_into_chunks_json (wm) enc (vec->u8 payload) slice-size)))
(defn make-reassembler [max-conc max-bytes max-age-ms] (let [^js W (.-WasmChunkReassembler (wm))] (wrap-handle :reasm (W. max-conc max-bytes max-age-ms))))
(defn reassembler-push [re-h now-ms chunk-map]
  (let [r (parse-json-raw (.push_json (unwrap-handle :reasm re-h) now-ms (json-str chunk-map)))]
    (case (get r "status")
      "complete" {:status :complete :id (get r "id") :enc (keyword (get r "enc")) :payload (b64->vec (get r "payload_b64"))}
      "dropped" {:status :dropped :id (get r "id") :reason (kebab-kw (get r "reason"))}
      "duplicate" {:status :duplicate}
      {:status :pending})))
(defn scrub-ice [cand allow-direct?] (.wasm_scrub_ice_candidate (wm) cand (boolean allow-direct?)))
(defn sanitize-sdp [sdp allow-direct?] (.wasm_sanitize_and_validate_sdp (wm) sdp (boolean allow-direct?)))
(defn allows-direct-in-mesh [a b members max-direct] (boolean (.wasm_allows_direct_in_mesh (wm) a b (json-str members) max-direct)))

;; ---------------------------------------------------------------------------
;; Encrypted Merkle blobs (AP2B), CIDv1/CARv1, and AP2F v1 framing
;; ---------------------------------------------------------------------------

(defn generate-blob-key [] (.generate_blob_key (wm)))

(defn pack-encrypted-blob-to-car [plaintext key-b64url chunk-size]
  (let [^js res (.pack_encrypted_blob_to_car (wm) (vec->u8 plaintext) key-b64url chunk-size)]
    {:descriptor-json (.-descriptor_json res)
     :descriptor (parse-json-raw (.-descriptor_json res))
     :car-bytes (u8->vec (.-car_bytes res))}))

(defn unpack-and-decrypt-car [car-bytes descriptor-json max-car-bytes]
  (u8->vec (.unpack_and_decrypt_car (wm) (vec->u8 car-bytes) descriptor-json max-car-bytes)))

(defn verify-blob-plaintext [descriptor-json plaintext]
  (boolean (.verify_blob_plaintext (wm) descriptor-json (vec->u8 plaintext))))

(defn encrypt-blob-chunk [key-b64url chunk-size total-size index is-last plaintext]
  (u8->vec (.encrypt_blob_chunk (wm) key-b64url chunk-size total-size index (boolean is-last) (vec->u8 plaintext))))

(defn decrypt-blob-chunk [key-b64url chunk-size total-size index is-last ciphertext]
  (when-let [u8 (.decrypt_blob_chunk (wm) key-b64url chunk-size total-size index (boolean is-last) (vec->u8 ciphertext))]
    (u8->vec u8)))

(defn blob-merkle-root [leaves]
  (u8->vec (.blob_merkle_root (wm) (json-str (mapv bytes->b64 leaves)))))

(defn blob-merkle-proof [leaves index]
  (u8->vec (.blob_merkle_proof (wm) (json-str (mapv bytes->b64 leaves)) index)))

(defn verify-blob-merkle-proof [leaf-bytes proof-bytes expected-root]
  (boolean (.verify_blob_merkle_proof (wm) (vec->u8 leaf-bytes) (vec->u8 proof-bytes) (vec->u8 expected-root))))

(defn cidv1-raw-from-bytes [data]
  (u8->vec (.cidv1_raw_from_bytes (wm) (vec->u8 data))))

(defn cidv1-to-base32 [cid-bytes]
  (.cidv1_to_base32 (wm) (vec->u8 cid-bytes)))

(defn cidv1-from-base32 [cid-str]
  (u8->vec (.cidv1_from_base32 (wm) cid-str)))

(defn cidv1-verify-bytes [cid-bytes data]
  (boolean (.cidv1_verify_bytes (wm) (vec->u8 cid-bytes) (vec->u8 data))))

(defn encode-ap2f-frame [kind transfer-id index total target-peer body]
  (u8->vec (.encode_ap2f_frame (wm) kind (vec->u8 transfer-id) index total target-peer (vec->u8 body))))

(defn decode-ap2f-frame [bytes]
  (when-let [s (.decode_ap2f_frame (wm) (vec->u8 bytes))]
    (let [m (parse-json-raw s)]
      {:kind (get m "kind")
       :transfer-id (b64->vec (get m "transfer_id_b64"))
       :index (get m "index")
       :total (get m "total")
       :target-peer (get m "target_peer")
       :body (b64->vec (get m "body_b64"))})))

(defn validate-blob-url [url]
  (boolean (.validate_blob_url (wm) (str url))))

(defn validate-blob-descriptor-json [bytes max-size allow-url?]
  (.validate_blob_descriptor_json (wm) (vec->u8 bytes) max-size (boolean allow-url?)))

(defn canonical-manifest-cid [chunk-size total-size merkle-root-b64url chunk-cids]
  (.canonical_manifest_cid (wm) chunk-size total-size merkle-root-b64url (json-str (vec chunk-cids))))

;; ---------------------------------------------------------------------------
;; Real-time SFrame media (RFC 9605 AES_256_GCM_SHA512_128)
;; ---------------------------------------------------------------------------

(defn sframe-make-kid [epoch-bytes ratchet-step stream-slot]
  (.wasm_sframe_make_kid (wm) (bytes->b64 epoch-bytes) ratchet-step stream-slot))

(defn sframe-split-kid [kid-hex]
  (let [m (parse-json-raw (.wasm_sframe_split_kid_json (wm) kid-hex))]
    {:epoch (b64->vec (get m "epoch_b64"))
     :ratchet-step (get m "ratchet_step")
     :stream-slot (get m "stream_slot")}))

(defn sframe-encode-header [kid-hex ctr-hex]
  (u8->vec (.wasm_sframe_encode_header (wm) kid-hex ctr-hex)))

(defn sframe-decode-header [bytes]
  (when-let [s (.wasm_sframe_decode_header_json (wm) (vec->u8 bytes))]
    (let [m (parse-json-raw s)]
      {:kid-hex (get m "kid_hex")
       :ctr-hex (get m "ctr_hex")
       :encoded-len (get m "encoded_len")})))

(defn media-key-epoch [mk-h] (b64->vec (.epoch_b64 (unwrap-handle :media-key mk-h))))
(defn media-key-epoch-b64 [mk-h] (.epoch_b64 (unwrap-handle :media-key mk-h)))
(defn media-key-gen [mk-h] (.gen (unwrap-handle :media-key mk-h)))
(defn media-key-sender [mk-h] (.sender_peer_id (unwrap-handle :media-key mk-h)))
(defn media-key-derive-step [mk-h ratchet-step stream-slot]
  (let [m (parse-json-raw (.derive_step_json (unwrap-handle :media-key mk-h) ratchet-step stream-slot))]
    {:kid-hex (get m "kid_hex")
     :key (b64->vec (get m "key_b64"))
     :salt (b64->vec (get m "salt_b64"))}))

(defn make-sframe-sender [mk-h stream-slot]
  (let [^js W (.-WasmSFrameSender (wm))]
    (wrap-handle :sframe-tx (if mk-h
                              (W. (unwrap-handle :media-key mk-h) stream-slot)
                              (.new_empty W stream-slot)))))
(defn sframe-sender-active? [tx-h] (boolean (.is_active (unwrap-handle :sframe-tx tx-h))))
(defn sframe-sender-install! [tx-h mk-h] (.install_epoch (unwrap-handle :sframe-tx tx-h) (unwrap-handle :media-key mk-h)))
(defn sframe-sender-ratchet! [tx-h] (.ratchet_forward (unwrap-handle :sframe-tx tx-h)))
(defn sframe-sender-kid [tx-h] (.current_kid_hex (unwrap-handle :sframe-tx tx-h)))
(defn sframe-sender-step [tx-h] (.ratchet_step (unwrap-handle :sframe-tx tx-h)))
(defn sframe-sender-ctr [tx-h] (.ctr_hex (unwrap-handle :sframe-tx tx-h)))
(defn sframe-sender-clear! [tx-h] (.clear (unwrap-handle :sframe-tx tx-h)) nil)
(defn sframe-sender-seal [tx-h frame meta prefix-len]
  (u8->vec (.seal (unwrap-handle :sframe-tx tx-h) (vec->u8 frame) (vec->u8 meta) prefix-len)))

(defn make-sframe-receiver [sender-peer-id]
  (let [^js W (.-WasmSFrameReceiver (wm))]
    (wrap-handle :sframe-rx (W. sender-peer-id))))
(defn sframe-receiver-install! [rx-h mk-h now-ms purge-prior?]
  (boolean (.install_epoch (unwrap-handle :sframe-rx rx-h) (unwrap-handle :media-key mk-h) now-ms (boolean purge-prior?))))
(defn sframe-receiver-purge-prior! [rx-h] (.purge_prior_epochs (unwrap-handle :sframe-rx rx-h)) nil)
(defn sframe-receiver-clear! [rx-h] (.clear (unwrap-handle :sframe-rx rx-h)) nil)
(defn sframe-receiver-open [rx-h now-ms frame meta prefix-len]
  (when-let [u8 (.open (unwrap-handle :sframe-rx rx-h) now-ms (vec->u8 frame) (vec->u8 meta) prefix-len)]
    (u8->vec u8)))
