(ns ap2p.crdt-test
  "Tests AP2C v1 wire parity, Yjs and Automerge sync over Room and MailboxClient,
   >64 KiB blob offload and segmented fallback, and live two-peer sync (cross-SDK
   ap2p-js interop in workspace builds, pure ap2p-cljs in standalone exports)."
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [ap2p.config :as cfg]
            [ap2p.crdt :as crdt]
            [ap2p.identity :as id]
            [ap2p.impl.wasm :as w]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]))

(def ^:private golden-hex
  "41503243010102010005646f632d3100112233445566778899aabbccddeeffdeadbeef")

(defn- vec->hex [bs]
  (.toString (js/Buffer.from (clj->js bs)) "hex"))

(defn- pure-clj? [x]
  (cond
    (nil? x) true
    (string? x) true
    (number? x) true
    (boolean? x) true
    (keyword? x) true
    (vector? x) (every? pure-clj? x)
    (map? x) (every? (fn [[k v]] (and (pure-clj? k) (pure-clj? v))) x)
    (set? x) (every? pure-clj? x)
    :else false))

(defn- wait-for [pred timeout-ms]
  (a/go
    (let [deadline (+ (js/Date.now) timeout-ms)]
      (loop []
        (cond
          (pred) true
          (> (js/Date.now) deadline) false
          :else (do (a/<! (a/timeout 20)) (recur)))))))

(defn- start-relay []
  (let [WS (js/require "ws")
        WSS (.-WebSocketServer WS)
        rooms (atom {})
        wss (new WSS #js {:host "127.0.0.1" :port 0 :path "/ws"})]
    (.on wss "connection"
         (fn [^js ws]
           (let [r-id (atom nil) p-id (atom nil)]
             (.on ws "message"
                  (fn [buf]
                    (let [m (js->clj (.parse js/JSON (.toString buf "utf8")))]
                      (case (get m "t")
                        "join"
                        (let [rid (get m "room") pid (get m "peer")
                              existing (get @rooms rid {})]
                          (reset! r-id rid)
                          (reset! p-id pid)
                          (.send ws (.stringify js/JSON (clj->js {"t" "peers" "peers" (vec (keys existing))})))
                          (doseq [[_ ^js o] existing]
                            (.send o (.stringify js/JSON (clj->js {"t" "peer-joined" "peer" pid}))))
                          (swap! rooms assoc-in [rid pid] ws))
                        "signal"
                        (when-let [^js tgt (get-in @rooms [@r-id (get m "to")])]
                          (.send tgt (.stringify js/JSON (clj->js {"t" "signal" "from" @p-id "payload" (get m "payload")}))))
                        "leave"
                        (when-let [rid @r-id]
                          (let [pid @p-id]
                            (swap! rooms update rid dissoc pid)
                            (doseq [[_ ^js o] (get @rooms rid)]
                              (.send o (.stringify js/JSON (clj->js {"t" "peer-left" "peer" pid}))))))
                        nil))))
             (.on ws "close"
                  (fn []
                    (when (and @r-id @p-id (= ws (get-in @rooms [@r-id @p-id])))
                      (swap! rooms update @r-id dissoc @p-id)
                      (doseq [[_ ^js o] (get @rooms @r-id)]
                        (.send o (.stringify js/JSON (clj->js {"t" "peer-left" "peer" @p-id}))))))))))
    (js/Promise. (fn [resolve]
                   (.once wss "listening"
                          (fn []
                            (let [port (.-port (.address wss))]
                              (resolve {:ws-url (str "ws://127.0.0.1:" port "/ws")
                                        :close! #(js/Promise. (fn [r] (.close wss (fn [] (r nil)))))}))))))))

(defn- start-mailbox []
  (let [http (js/require "node:http")
        rooms (atom {})
        next-seq (atom (js/BigInt 1))
        srv (.createServer http
                           (fn [^js req ^js res]
                             (let [u (js/URL. (.-url req) "http://127.0.0.1")
                                   p (.-pathname u)]
                               (cond
                                 (and (= "GET" (.-method req)) (= "/mailbox-credentials" p))
                                 (do (.writeHead res 200 #js {"Content-Type" "application/json"})
                                     (.end res "{\"token\":\"t\",\"ttl\":3600}"))
                                 :else
                                 (if-let [[_ enc] (re-matches #"/mailbox/v1/rooms/([^/]+)/messages" p)]
                                   (let [rid (js/decodeURIComponent enc)]
                                     (case (.-method req)
                                       "POST"
                                       (let [chunks #js []]
                                         (.on req "data" #(.push chunks %))
                                         (.on req "end"
                                              (fn []
                                                (let [body (.concat js/Buffer chunks)
                                                      s @next-seq
                                                      _ (reset! next-seq (js* "(~{} + 1n)" s))
                                                      ss (str s)]
                                                  (swap! rooms update rid (fnil conj []) {"seq" ss "payload" (.toString body "base64")})
                                                  (.writeHead res 201 #js {"Content-Type" "application/json"})
                                                  (.end res (.stringify js/JSON (clj->js {"seq" ss "deduped" false})))))))
                                       "GET"
                                       (let [after (js/BigInt (or (.get (.-searchParams u) "after") "0"))
                                             all (get @rooms rid [])
                                             msgs (filterv (fn [item] (js* "(BigInt(~{}) > ~{})" (get item "seq") after)) all)
                                             oldest (if (seq all) (get (first all) "seq") "0")
                                             latest (if (seq all) (get (peek all) "seq") "0")]
                                         (.writeHead res 200 #js {"Content-Type" "application/json"})
                                         (.end res (.stringify js/JSON (clj->js {"messages" msgs "has_more" false "oldest_seq" oldest "latest_seq" latest}))))
                                       (do (.writeHead res 405) (.end res))))
                                   (do (.writeHead res 404) (.end res)))))))]
    (js/Promise. (fn [resolve]
                   (.listen srv 0 "127.0.0.1"
                            (fn []
                              (resolve {:base-url (str "http://127.0.0.1:" (.-port (.address srv)))
                                        :close! #(js/Promise. (fn [r] (.close srv (fn [] (r nil)))))})))))))

(defn- make-mem-blob-store []
  (let [crypto (js/require "node:crypto")
        store (atom {})
        puts (atom 0)
        gets (atom 0)]
    {:puts puts
     :gets gets
     :store {:put! (fn [bvec]
                     (swap! puts inc)
                     (let [buf (js/Buffer.from (clj->js bvec))
                           h (.digest (.update (.createHash crypto "sha256") buf) "hex")
                           cid (str "bafk-" (subs h 0 16))]
                       (swap! store assoc cid bvec)
                       (js/Promise.resolve
                        {:v 1
                         :cid cid
                         :key "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                         :size (count bvec)
                         :merkle_root (.digest (.update (.createHash crypto "sha256") buf) "base64url")
                         :chunk_size 16384})))
             :get! (fn [desc]
                     (swap! gets inc)
                     (if-let [v (get @store (:cid desc))]
                       (js/Promise.resolve v)
                       (js/Promise.reject (js/Error. "missing blob"))))}}))

(deftest ap2c-golden-vector-and-purity
  (let [enc (crdt/encode-frame {:engine :yjs
                                :kind :sync-step2
                                :doc-id "doc-1"
                                :target-peer "00112233445566778899aabbccddeeff"
                                :body [0xde 0xad 0xbe 0xef]})
        dec (crdt/decode-frame enc)]
    (is (= golden-hex (vec->hex enc)))
    (is (true? (crdt/ap2c-frame? enc)))
    (is (false? (crdt/ap2c-frame? [1 2 3 4])))
    (is (pure-clj? dec))
    (is (= {:engine :yjs
            :kind :sync-step2
            :doc-id "doc-1"
            :target-peer "00112233445566778899aabbccddeeff"
            :body [0xde 0xad 0xbe 0xef]}
           dec))
    (is (nil? (crdt/decode-frame (assoc enc 4 2))))
    (is (nil? (crdt/decode-frame (subvec enc 0 12))))))

(defn- <!p [p]
  (let [ch (a/chan 1)]
    (-> p
        (.then (fn [v] (a/put! ch {:ok v}) (a/close! ch)))
        (.catch (fn [e] (a/put! ch {:error (or (.-message e) (str e))}) (a/close! ch))))
    ch))

(defn- y-text-insert! [^js doc name idx s]
  (.insert (.getText doc name) idx s))

(defn- y-text-str [^js doc name]
  (.toString (.getText doc name)))

(defn- y-map-set! [^js doc name k v]
  (.set (.getMap doc name) k v))

(defn- y-map-get [^js doc name k]
  (.get (.getMap doc name) k))

(defn- y-encode-update [^js Y doc]
  (.encodeStateAsUpdate Y doc))

(defn- y-new-doc [^js Y]
  (new (.-Doc Y)))

(defn- y-new-awareness [^js aw-mod doc]
  (new (.-Awareness aw-mod) doc))

(defn- y-aw-set-local! [^js aw k v]
  (.setLocalStateField aw k v))

(defn- y-aw-user-name [^js aw1 ^js aw2]
  (when-let [^js s (.get (.getStates aw2) (.-clientID aw1))]
    (.-name (.-user s))))

(defn- am-init [^js AM]
  (.init AM))

(defn- am-from-peer2 [^js d]
  (.-fromPeer2 d))

(defn- am-from-cljs [^js d]
  (.-fromCljs d))

(defn- js-str-repeat [^js s n]
  (.repeat s n))

(defn- js-len [^js s]
  (.-length s))

(defn- make-js-cfg [^js js-sdk ns]
  (new (.-NamespaceConfig js-sdk) ns))

(defn- make-js-sec [^js js-sdk b64]
  (.fromBase64Url (.-RoomSecret js-sdk) b64))

(defn- js-connect-room [^js js-sdk opts]
  (.connect (.-Room js-sdk) opts))

(defn- js-verified-len [^js r2]
  (.-length (.verifiedPeers r2)))

(defn- make-js-yjs [^js js-sdk opts]
  (let [^js p (new (.-YjsProvider js-sdk) opts)]
    {:close! #(.close p)}))

(defn- make-js-am [^js js-sdk opts]
  (let [^js p (new (.-AutomergeProvider js-sdk) opts)]
    {:change! #(.change p %)
     :doc #(.-doc p)
     :cursor-for (fn [pid]
                   (when-let [^js s (.get (.getRemoteAwareness p) pid)]
                     (.-cursor s)))
     :close! #(.close p)}))

(defn- js-close! [^js x] (.close x))
(defn- js-dispose! [^js x] (.dispose x))
(defn- js-init-wasm [^js x] (.initWasm x))

(defn- resolve-js-interop []
  (let [^js fs (js/require "node:fs")
        ^js path (js/require "node:path")
        sdk-root (.resolve path js/__dirname "..")
        monorepo? (and (.existsSync fs (.resolve path sdk-root ".." ".." "Cargo.toml"))
                       (not (.existsSync fs (.join path sdk-root "spec" "vectors"))))
        require-js? (= "1" (.. js/process -env -AP2P_REQUIRE_JS_INTEROP))
        want-js? (or require-js? monorepo?)
        js-idx (.resolve path sdk-root ".." "ap2p-js" "dist" "index.js")]
    (when want-js?
      (if (.existsSync fs js-idx)
        (try {:sdk (js/require js-idx)}
             (catch :default e {:error (or (.-message e) (str e))}))
        {:error (str "missing built ap2p-js bundle at " js-idx)}))))

(deftest yjs-and-automerge-live-and-offline-sync
  (async done
    (a/go
      (let [Y (js/require "yjs")
            aw-mod (js/require "y-protocols/awareness")
            AM (js/require "@automerge/automerge")
            js-load (resolve-js-interop)
            js-sdk (:sdk js-load)
            init-res (when js-sdk (a/<! (<!p (js-init-wasm js-sdk))))]
        (if (or (:error js-load) (:error init-res))
          (do
            (is (nil? (:error js-load)) (str "ap2p-js load failed: " (:error js-load)))
            (is (nil? (:error init-res)) (str "ap2p-js initWasm failed: " (:error init-res)))
            (done))
          (do
            (println (if js-sdk
                       "[crdt-test] peer2 mode: ap2p-js cross-SDK interop"
                       "[crdt-test] peer2 mode: ap2p-cljs standalone"))
            (let [relay (:ok (a/<! (<!p (start-relay))))
                  mbx-srv (:ok (a/<! (<!p (start-mailbox))))
                  c (cfg/namespace-config "org.example.cljs-crdt/v1")
                  sec (id/generate-secret)
                  r1 (:room (a/<! (room/join {:ws-url (:ws-url relay) :config c :secret sec :ip-privacy :ws-only})))
                  peer2 (if js-sdk
                          (let [js-cfg (make-js-cfg js-sdk "org.example.cljs-crdt/v1")
                                js-sec (make-js-sec js-sdk (id/secret->b64url sec))
                                r2 (:ok (a/<! (<!p (js-connect-room js-sdk #js {:wsUrl (:ws-url relay) :config js-cfg :secret js-sec :ipPrivacy "ws_only"}))))]
                            {:verified-count #(js-verified-len r2)
                             :connect-yjs! (fn [doc aw]
                                             (make-js-yjs js-sdk #js {:doc doc :Y Y :room r2 :docId "interop-y" :awareness aw :awarenessProtocol aw-mod}))
                             :connect-automerge! (fn []
                                                   (make-js-am js-sdk #js {:Automerge AM :doc (am-init AM) :room r2 :docId "interop-am"}))
                             :close-room! #(js-close! r2)
                             :dispose! (fn [] (js-dispose! js-sec) (js-dispose! js-cfg))})
                          (let [r2 (:room (a/<! (room/join {:ws-url (:ws-url relay) :config c :secret sec :ip-privacy :ws-only})))]
                            {:verified-count (fn [] (count (room/verified-peers r2)))
                             :connect-yjs! (fn [doc aw]
                                             (let [p (crdt/connect-yjs! {:doc doc :Y Y :room r2 :doc-id "interop-y" :awareness aw :awareness-protocol aw-mod})]
                                               {:close! #(crdt/close! p)}))
                             :connect-automerge! (fn []
                                                   (let [p (crdt/connect-automerge! {:Automerge AM :doc (am-init AM) :room r2 :doc-id "interop-am"})]
                                                     {:change! #(crdt/automerge-change! p %)
                                                      :doc #(crdt/automerge-doc p)
                                                      :cursor-for (fn [pid] (:cursor (get (crdt/remote-awareness p) pid)))
                                                      :close! #(crdt/close! p)}))
                             :close-room! #(room/leave! r2)
                             :dispose! (fn [])}))
                  ;; 1) Live Yjs over Room
                  d1 (y-new-doc Y)
                  d2 (y-new-doc Y)
                  a1 (y-new-awareness aw-mod d1)
                  a2 (y-new-awareness aw-mod d2)
                  p1 (crdt/connect-yjs! {:doc d1 :Y Y :room r1 :doc-id "interop-y" :awareness a1 :awareness-protocol aw-mod})
                  p2 ((:connect-yjs! peer2) d2 a2)
                  _ (is (true? (a/<! (wait-for #(and (= 1 (count (room/verified-peers r1)))
                                                     (= 1 ((:verified-count peer2))))
                                               5000))))
                  _ (y-text-insert! d1 "t" 0 "cljs+")
                  _ (y-text-insert! d2 "t" 0 "peer2+")
                  _ (y-aw-set-local! a1 "user" #js {:name "cljs-peer"})
                  _ (is (true? (a/<! (wait-for #(let [t1 (y-text-str d1 "t")
                                                      t2 (y-text-str d2 "t")]
                                                  (and (= t1 t2)
                                                       (contains? #{"cljs+peer2+" "peer2+cljs+"} t1)))
                                               5000))))
                  _ (is (true? (a/<! (wait-for #(= "cljs-peer" (y-aw-user-name a1 a2))
                                               5000))))
                  _ (crdt/close! p1)
                  _ ((:close! p2))
                  ;; 2) Live Automerge over Room
                  am1 (crdt/connect-automerge! {:Automerge AM :doc (am-init AM) :room r1 :doc-id "interop-am"})
                  am2 ((:connect-automerge! peer2))
                  _ (crdt/automerge-change! am1 (fn [^js d] (set! (.-fromCljs d) "yes")))
                  _ ((:change! am2) (fn [^js d] (set! (.-fromPeer2 d) "yes")))
                  _ (crdt/set-awareness! am1 {:cursor 7})
                  _ (is (true? (a/<! (wait-for #(and (= "yes" (am-from-peer2 (crdt/automerge-doc am1)))
                                                     (= "yes" (am-from-cljs ((:doc am2)))))
                                               5000))))
                  _ (is (true? (a/<! (wait-for #(= 7 ((:cursor-for am2) (room/peer-id r1)))
                                               5000))))
                  _ (crdt/close! am1)
                  _ ((:close! am2))
                  _ (room/leave! r1)
                  _ ((:close-room! peer2))
                  ;; 3) Offline Yjs >64 KiB BlobStore offload (0x13) + segmented fallback (0x12)
                  {:keys [store puts gets]} (make-mem-blob-store)
                  sec2 (id/generate-secret)
                  m1 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec2})
                  m2 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec2})
                  big1 (y-new-doc Y)
                  big2 (y-new-doc Y)
                  bp1 (crdt/connect-yjs! {:doc big1 :Y Y :mailbox m1 :doc-id "big-blob" :blob-store store :batch-interval-ms 5000})
                  bp2 (crdt/connect-yjs! {:doc big2 :Y Y :mailbox m2 :doc-id "big-blob" :blob-store store :batch-interval-ms 5000})
                  _ (y-text-insert! big1 "t" 0 (js-str-repeat "A" 70000))
                  _ (a/<! (crdt/flush-mailbox! bp1))
                  _ (is (= 1 @puts))
                  sync-res (a/<! (crdt/sync-mailbox! bp2))
                  _ (is (= 1 (:applied sync-res)))
                  _ (is (= 1 @gets))
                  _ (is (= 70000 (js-len (y-text-str big2 "t"))))
                  _ (crdt/close! bp1)
                  _ (crdt/close! bp2)
                  _ (mbx/close! m1)
                  _ (mbx/close! m2)
                  ;; Segmented fallback
                  sec3 (id/generate-secret)
                  ms1 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec3})
                  ms2 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec3})
                  s1 (y-new-doc Y)
                  s2 (y-new-doc Y)
                  sp1 (crdt/connect-yjs! {:doc s1 :Y Y :mailbox ms1 :doc-id "big-seg" :batch-interval-ms 5000 :max-inline-bytes 40000})
                  sp2 (crdt/connect-yjs! {:doc s2 :Y Y :mailbox ms2 :doc-id "big-seg" :batch-interval-ms 5000 :max-inline-bytes 40000})
                  _ (y-text-insert! s1 "t" 0 (js-str-repeat "B" 75000))
                  _ (a/<! (crdt/flush-mailbox! sp1))
                  sres (a/<! (crdt/sync-mailbox! sp2))
                  _ (is (= 1 (:applied sres)))
                  _ (is (= 75000 (js-len (y-text-str s2 "t"))))
                  _ (crdt/close! sp1)
                  _ (crdt/close! sp2)
                  _ (mbx/close! ms1)
                  _ (mbx/close! ms2)]
              ((:dispose! peer2))
              (id/close! sec3)
              (id/close! sec2)
              (id/close! sec)
              (cfg/close! c)
              (a/<! (<!p ((:close! relay))))
              (a/<! (<!p ((:close! mbx-srv))))
              (done))))))))

(deftest malformed-mailbox-delta-and-automerge-guard
  (async done
    (a/go
      (let [Y (js/require "yjs")
            mbx-srv (:ok (a/<! (<!p (start-mailbox))))
            c (cfg/namespace-config "org.example.cljs-crdt-res/v1")
            sec (id/generate-secret)
            m1 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec})
            m2 (mbx/connect {:base-url (:base-url mbx-srv) :config c :secret sec})
            bad-frame (crdt/encode-frame {:engine :yjs :kind :mailbox-delta :doc-id "res" :body [0xff 0xff]})
            _ (a/<! (mbx/deposit-bytes! m1 bad-frame))
            src (y-new-doc Y)
            _ (y-map-set! src "m" "ok" true)
            upd (js->clj (js/Array.from (y-encode-update Y src)))
            good-frame (crdt/encode-frame {:engine :yjs :kind :mailbox-delta :doc-id "res" :body upd})
            _ (a/<! (mbx/deposit-bytes! m1 good-frame))
            dst (y-new-doc Y)
            p (crdt/connect-yjs! {:doc dst :Y Y :mailbox m2 :doc-id "res" :batch-interval-ms 5000})
            sres (a/<! (crdt/sync-mailbox! p))]
        (is (= 1 (:applied sres)))
        (is (true? (y-map-get dst "m" "ok")))
        (is (thrown? js/Error (crdt/automerge-doc p)))
        (crdt/close! p)
        (mbx/close! m1)
        (mbx/close! m2)
        (id/close! sec)
        (cfg/close! c)
        (a/<! (<!p ((:close! mbx-srv))))
        (done)))))
