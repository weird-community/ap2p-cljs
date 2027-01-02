(ns ap2p.parity-upgrade-test
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]
            [ap2p.turn :as turn]))

(defn- start-relay! [get-reject-code]
  (let [WS (js/require "ws")
        ^js wss (new (.-WebSocketServer WS) #js {:host "127.0.0.1" :port 0})
        rooms (atom {})]
    (js/Promise.
     (fn [resolve]
       (.once wss "listening"
              (fn []
                (let [port (.-port (.address wss))]
                  (.on wss "connection"
                       (fn [^js ws]
                         (let [joined (atom nil)]
                           (.on ws "message"
                                (fn [data]
                                  (let [^js msg (try (.parse js/JSON (.toString data "utf8")) (catch :default _ nil))]
                                    (when msg
                                      (case (.-t msg)
                                        "join"
                                        (if-let [rej (get-reject-code)]
                                          (do
                                            (.send ws (.stringify js/JSON #js {:t "error" :code rej :message "rejected"}))
                                            (js/setTimeout #(.close ws) 20))
                                          (let [rm (.-room msg)
                                                pr (.-peer msg)
                                                existing (vec (keys (get @rooms rm {})))]
                                            (doseq [[_ ^js pws] (get @rooms rm {})]
                                              (try (.send pws (.stringify js/JSON #js {:t "peer-joined" :peer pr})) (catch :default _ nil)))
                                            (swap! rooms assoc-in [rm pr] ws)
                                            (reset! joined {:room rm :peer pr})
                                            (.send ws (.stringify js/JSON #js {:t "peers" :peers (clj->js existing)}))))
                                        "signal"
                                        (when-let [{:keys [room peer]} @joined]
                                          (when-let [^js target (get-in @rooms [room (.-to msg)])]
                                            (.send target (.stringify js/JSON #js {:t "signal" :from peer :payload (.-payload msg)}))))
                                        "ping" (.send ws (.stringify js/JSON #js {:t "pong"}))
                                        "leave" (.close ws)
                                        nil)))))
                           (.on ws "close"
                                (fn []
                                  (when-let [{:keys [room peer]} @joined]
                                    (swap! rooms update room dissoc peer)
                                    (doseq [[_ ^js pws] (get @rooms room {})]
                                      (try (.send pws (.stringify js/JSON #js {:t "peer-left" :peer peer})) (catch :default _ nil)))))))))
                  (resolve {:url (str "ws://127.0.0.1:" port "/ws")
                            :close! #(js/Promise. (fn [res]
                                                    (doseq [^js c (array-seq (js/Array.from (.-clients wss)))]
                                                      (try (.terminate c) (catch :default _ nil)))
                                                    (.close wss (fn [] (res true)))))}))))))))

(deftest unicast-keys-transport-and-key-seeds
  (async done
    (a/go
      (let [ed-seed (vec (repeat 32 0x11))
            ml-seed (vec (repeat 32 0x22))
            id-a (id/from-key-seeds ed-seed ml-seed)
            expected-ed (id/ed-pub id-a)
            expected-ml (id/mldsa-pub id-a)
            _ (is (thrown? js/Error (id/from-key-seeds (vec (repeat 32 0)) ml-seed)))
            relay (a/<! (let [ch (a/chan 1)] (.then (start-relay! (constantly nil)) #(do (a/put! ch %) (a/close! ch))) ch))
            c (cfg/namespace-config "org.example.cljs-parity/v1")
            sec (id/generate-secret)
            rb (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :ip-privacy :ws-only})))
            b-verified (atom nil)
            b-msgs (atom [])
            b-bins (atom [])
            c-count (atom 0)
            _ (room/subscribe! rb (fn [ev]
                                    (when (and (= :peer-verified (:type ev)) (nil? @b-verified))
                                      (reset! b-verified ev))
                                    (when (= :message (:type ev)) (swap! b-msgs conj (:payload ev)))
                                    (when (= :binary (:type ev)) (swap! b-bins conj (:data ev)))))
            ra (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :identity id-a :ip-privacy :ws-only})))
            rc (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :ip-privacy :ws-only})))]
        (room/subscribe! rc (fn [ev]
                              (when (#{:message :binary} (:type ev)) (swap! c-count inc))))
        (a/<! (a/timeout 400))
        (is (some? @b-verified))
        (is (= expected-ed (get-in @b-verified [:public-keys :ed25519])))
        (is (= expected-ml (get-in @b-verified [:public-keys :mldsa65])))
        (is (= expected-ed (:ed25519 (room/peer-public-keys rb (room/peer-id ra)))))
        (is (= expected-ml (get-in (room/peer-identity rb (room/peer-id ra)) [:public-keys :mldsa65])))
        (is (= :signaling (room/peer-transport ra (room/peer-id rb))))
        (room/send-msg-to! ra (room/peer-id rb) {"secret" "for-bob"})
        (room/send-binary-to! ra (room/peer-id rb) [1 2 3 4])
        (a/<! (a/timeout 250))
        (is (= 1 (count (filter #(= "for-bob" (get % "secret")) @b-msgs))))
        (is (= [[1 2 3 4]] @b-bins))
        (is (zero? @c-count))
        (is (= :ap2p/peer-not-found
               (try
                 (room/send-msg-to! ra "0123456789abcdef0123456789abcdef" {})
                 nil
                 (catch :default e (:type (ex-data e))))))
        (let [cpid (room/peer-id rc)]
          (room/leave! rc)
          (a/<! (a/timeout 200))
          (is (= :ap2p/peer-not-found
                 (try
                   (room/send-binary-to! ra cpid [9 9])
                   nil
                   (catch :default e (:type (ex-data e)))))))
        (room/leave! rb)
        (room/leave! ra)
        ((:close! relay))
        (id/close! id-a)
        (id/close! sec)
        (cfg/close! c)
        (done)))))

(deftest relay-error-fatal-pause-and-wake
  (async done
    (a/go
      (let [rej (atom "room-full")
            relay (a/<! (let [ch (a/chan 1)] (.then (start-relay! #(deref rej)) #(do (a/put! ch %) (a/close! ch))) ch))
            c (cfg/namespace-config "org.example.cljs-err/v1")
            sec (id/generate-secret)
            r (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :ip-privacy :ws-only})))
            errs (atom [])
            joined? (atom false)]
        (room/subscribe! r (fn [ev]
                             (when (= :relay-error (:type ev)) (swap! errs conj ev))
                             (when (and (= :connection-status (:type ev))
                                        (= :joined (get-in ev [:status :state])))
                               (reset! joined? true))))
        (a/<! (a/timeout 200))
        (is (= "room-full" (:code (first @errs))))
        (reset! rej nil)
        (a/<! (room/wake! r))
        (a/<! (a/timeout 200))
        (is (true? @joined?))
        (room/leave! r)
        ((:close! relay))
        (id/close! sec)
        (cfg/close! c)
        (done)))))

(defn- destroy-sock! [^js s]
  (.destroy s))

(defn- close-srv! [^js s]
  (.close s))

(defn- make-fwd-server [relay-port stall? active]
  (let [^js net (js/require "node:net")]
    (.createServer net
                   (fn [^js client]
                     (swap! active conj client)
                     (.on client "close" #(swap! active disj client))
                     (if @stall?
                       (.on client "error" (fn [_] nil))
                       (let [^js up (.connect net relay-port "127.0.0.1")]
                         (swap! active conj up)
                         (.on up "close" #(swap! active disj up))
                         (.pipe client up)
                         (.pipe up client)
                         (.on client "error" #(.destroy up))
                         (.on up "error" #(.destroy client))))))))

(defn- listen-fwd! [^js fwd]
  (let [ch (a/chan 1)]
    (.listen fwd 0 "127.0.0.1"
             #(do (a/put! ch (.-port (.address fwd))) (a/close! ch)))
    ch))

(defn- start-relay-ch []
  (let [ch (a/chan 1)]
    (.then (start-relay! (constantly nil))
           (fn [r] (a/put! ch r) (a/close! ch)))
    ch))

(deftest wake-cancels-stalled-in-flight-connect
  (async done
    (a/go
      (let [relay (a/<! (start-relay-ch))
            relay-port (js/Number (.-port (js/URL. (:url relay))))
            stall? (atom false)
            active (atom #{})
            fwd (make-fwd-server relay-port stall? active)
            fwd-port (a/<! (listen-fwd! fwd))
            c (cfg/namespace-config "org.example.cljs-stall/v1")
            sec (id/generate-secret)
            r (:room (a/<! (room/join {:ws-url (str "ws://127.0.0.1:" fwd-port "/ws") :config c :secret sec :ip-privacy :ws-only})))
            joined-ch (a/chan 4)]
        (room/subscribe! r (fn [ev]
                             (when (and (= :connection-status (:type ev))
                                        (= :joined (get-in ev [:status :state])))
                               (a/put! joined-ch true))))
        (reset! stall? true)
        (doseq [s @active] (destroy-sock! s))
        (a/<! (a/timeout 900))
        (reset! stall? false)
        (let [t0 (js/Date.now)]
          (a/<! (room/wake! r))
          (let [[v _] (a/alts! [joined-ch (a/timeout 2500)])]
            (is (true? v))
            (is (< (- (js/Date.now) t0) 2500))))
        (room/leave! r)
        (doseq [s @active] (destroy-sock! s))
        (close-srv! fwd)
        ((:close! relay))
        (id/close! sec)
        (cfg/close! c)
        (done)))))

(deftest mailbox-cursors-replay-shared-origin-token-and-turn
  (async done
    (a/go
      (let [http (js/require "node:http")
            origin "https://app.example"
            mint-count (atom 0)
            revoked (atom nil)
            seq-ctr (atom 100)
            store (atom {})
            server (.createServer http
                                  (fn [^js req ^js res]
                                    (let [u (js/URL. (.-url req) "http://127.0.0.1")
                                          path (.-pathname u)
                                          method (.-method req)]
                                      (cond
                                        (and (= method "GET") (= path "/mailbox-credentials"))
                                        (if (not= origin (aget (.-headers req) "origin"))
                                          (do (.writeHead res 403) (.end res "{}"))
                                          (let [n (swap! mint-count inc)]
                                            (.writeHead res 200 #js {"Content-Type" "application/json"})
                                            (.end res (.stringify js/JSON #js {:token (str "tok-" n) :ttl 3600}))))
                                        (and (= method "GET") (= path "/turn-credentials"))
                                        (if (not= origin (aget (.-headers req) "origin"))
                                          (do (.writeHead res 403) (.end res "{}"))
                                          (do (.writeHead res 200 #js {"Content-Type" "application/json"})
                                              (.end res (.stringify js/JSON #js {:urls #js ["stun:bad.example:3478" "turns:relay.example:5349"]
                                                                                 :username "u1"
                                                                                 :credential "supersecret"
                                                                                 :ttl 10}))))
                                        (.startsWith path "/mailbox/v1/rooms/")
                                        (if (and @revoked (= (aget (.-headers req) "authorization") (str "Bearer " @revoked)))
                                          (do (.writeHead res 401) (.end res "{}"))
                                          (let [rm (nth (.split path "/") 4)]
                                            (cond
                                              (= method "POST")
                                              (let [chunks (atom [])]
                                                (.on req "data" #(swap! chunks conj %))
                                                (.on req "end"
                                                     (fn []
                                                       (let [cur (dec (swap! seq-ctr inc))
                                                             body (js/Buffer.concat (into-array @chunks))]
                                                         (swap! store update rm (fnil conj []) {:seq (str cur) :body body})
                                                         (.writeHead res 201 #js {"Content-Type" "application/json"})
                                                         (.end res (.stringify js/JSON #js {:seq (str cur)}))))))
                                              (= method "GET")
                                              (let [after (js/BigInt (or (.get (.-searchParams u) "after") "0"))
                                                    limit (js/parseInt (or (.get (.-searchParams u) "limit") "50") 10)
                                                    xs (get @store rm [])]
                                                (if (empty? xs)
                                                  (do (.writeHead res 404) (.end res "{}"))
                                                  (let [filtered (vec (filter #(js* "(~{} > ~{})" (js/BigInt (:seq %)) after) xs))
                                                        page (clj->js (map (fn [{:keys [seq body]}]
                                                                             {:seq seq :payload (.toString body "base64")})
                                                                           (take limit filtered)))]
                                                    (.writeHead res 200 #js {"Content-Type" "application/json"})
                                                    (.end res (.stringify js/JSON #js {:oldest_seq (:seq (first xs))
                                                                                       :has_more (> (count filtered) limit)
                                                                                       :messages page})))))
                                              :else (do (.writeHead res 404) (.end res "{}")))))
                                        :else (do (.writeHead res 404) (.end res "{}"))))))
            base-url (a/<! (let [ch (a/chan 1)]
                             (.listen server 0 "127.0.0.1"
                                      #(do (a/put! ch (str "http://127.0.0.1:" (.-port (.address server)))) (a/close! ch)))
                             ch))
            provider (mbx/open-mint-token-provider {:origin-header origin})
            chs (mapv #(mbx/fetch-token! provider base-url (str "room-" %)) (range 15))
            toks (loop [cs chs acc []]
                   (if (seq cs)
                     (recur (next cs) (conj acc (a/<! (first cs))))
                     acc))
            _ (is (= 1 @mint-count))
            _ (is (every? #(= "tok-1" (:token %)) toks))
            c (cfg/namespace-config "org.example.cljs-mbx/v1")
            sec (id/generate-secret)
            c1 (mbx/connect {:base-url base-url :origin-header origin :token-provider provider :config c :secret sec :rotation {:mode :static}})]
        (a/<! (mbx/deposit! c1 {"n" 1}))
        (a/<! (mbx/deposit! c1 {"n" 2}))
        (let [envs (:messages (a/<! (mbx/poll-messages! c1)))]
          (is (= 2 (count envs)))
          (is (= "static" (:bucket (first envs))))
          (is (= "100" (:seq (first envs))))
          (is (= "101" (:seq (second envs)))))
        (let [saved (mbx/export-cursors-json c1)
              c2 (mbx/connect {:base-url base-url :origin-header origin :token-provider provider :cursors-json saved :config c :secret sec :rotation {:mode :static}})]
          (is (empty? (:messages (a/<! (mbx/poll-messages! c2)))))
          (let [page (a/<! (mbx/replay! c2 {:after "10" :limit 1}))]
            (is (true? (:gap page)))
            (is (true? (:has-more page)))
            (is (= 1 (count (:items page))))
            (is (= "100" (:seq (first (:items page))))))
          (reset! revoked "tok-1")
          (is (some? (:seq (a/<! (mbx/deposit! c2 {"n" 3})))))
          (is (= 2 @mint-count))
          (mbx/close! c2))
        (let [tp (turn/credentials-provider {:base-url base-url :origin-header origin :bearer-token "turn-secret-tok"})
              srvs (:servers (a/<! (turn/fetch-servers! tp)))]
          (is (= 1 (count srvs)))
          (is (= ["turns:relay.example:5349"] (turn/server-urls (first srvs))))
          (is (not (.includes (pr-str (first srvs)) "supersecret")))
          (is (not (.includes (pr-str tp) "turn-secret-tok")))
          (is (not (.includes (pr-str provider) "https://app.example"))))
        (is (thrown? js/Error (turn/credentials-provider {:base-url "https://hidden.onion"})))
        (mbx/close! c1)
        (id/close! sec)
        (cfg/close! c)
        (.close server #(done))))))

(def ^:private retrust-offer-sdp
  "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n")

(def ^:private retrust-ans-sdp
  "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n")

(defn- wait-transport-seq! [evs-atom want timeout-ms]
  (let [ch (a/chan 1)
        start (js/Date.now)]
    (letfn [(step []
              (let [cur @evs-atom]
                (cond
                  (>= (count cur) (count want)) (do (a/put! ch cur) (a/close! ch))
                  (>= (- (js/Date.now) start) timeout-ms) (do (a/put! ch cur) (a/close! ch))
                  :else (js/setTimeout step 20))))]
      (step))
    ch))

(deftest direct-trust-withdraw-and-regrant-emits-transport-events-both-roles
  (async done
    (a/go
      (let [relay (a/<! (start-relay-ch))
            c (cfg/namespace-config "org.example.cljs-retrust/v1")]
        (doseq [x-offerer? [true false]]
          (let [sec (id/generate-secret)
                id-x (if x-offerer? "0000000000000000000000000000001a" "0000000000000000000000000000002b")
                id-y (if x-offerer? "0000000000000000000000000000002b" "0000000000000000000000000000001a")
                hub (atom {})
                mk-factory (fn [owner]
                             (fn [{:keys [peer-id]}]
                               (let [closed? (atom false)
                                     cbs (atom nil)
                                     paired (atom nil)
                                     entry {:closed? closed? :cbs cbs :paired paired}]
                                 (swap! hub assoc [owner peer-id] entry)
                                 {:register! (fn [m] (reset! cbs m))
                                  :create-offer! (fn []
                                                   (js/setTimeout #(when-not @closed?
                                                                     (when-let [f (:on-local-offer @cbs)] (f retrust-offer-sdp)))
                                                                  0))
                                  :create-answer! (fn [_]
                                                    (when-not @closed?
                                                      (let [other (get @hub [peer-id owner])]
                                                        (when (and other (not @(:closed? other)))
                                                          (reset! paired other)
                                                          (reset! (:paired other) entry))
                                                        (when-let [f (:on-local-answer @cbs)] (f retrust-ans-sdp))
                                                        (js/setTimeout
                                                         #(when-not @closed?
                                                            (when-let [f (:on-dc-open @cbs)] (f))
                                                            (when (and other
                                                                       (identical? (get @hub [peer-id owner]) other)
                                                                       (not @(:closed? other)))
                                                              (when-let [of (:on-dc-open @(:cbs other))] (of))))
                                                         20))))
                                  :close! (fn []
                                            (when-not @closed?
                                              (reset! closed? true)
                                              (when (identical? (get @hub [owner peer-id]) entry)
                                                (swap! hub dissoc [owner peer-id]))
                                              (let [other @paired]
                                                (reset! paired nil)
                                                (when (and other (not @(:closed? other)))
                                                  (js/setTimeout
                                                   #(when (and (identical? (get @hub [peer-id owner]) other)
                                                               (not @(:closed? other)))
                                                      (when-let [of (:on-dc-closed @(:cbs other))] (of)))
                                                   5)))))})))
                x-evs (atom [])
                y-evs (atom [])
                rx (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :peer-id id-x
                                            :ip-privacy :trusted-direct :has-turn? false
                                            :rtc-factory (mk-factory id-x) :allows-direct? (fn [_ _] true)})))
                _ (room/subscribe! rx (fn [e] (when (and (= :peer-transport-changed (:type e)) (= (:peer-id e) id-y))
                                                (swap! x-evs conj (:transport e)))))
                ry (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :peer-id id-y
                                            :ip-privacy :trusted-direct :has-turn? false
                                            :rtc-factory (mk-factory id-y) :allows-direct? (fn [_ _] true)})))
                _ (room/subscribe! ry (fn [e] (when (and (= :peer-transport-changed (:type e)) (= (:peer-id e) id-x))
                                                (swap! y-evs conj (:transport e)))))]
            (is (= [:signaling :direct-rtc] (a/<! (wait-transport-seq! x-evs [:signaling :direct-rtc] 4000))))
            (is (= [:signaling :direct-rtc] (a/<! (wait-transport-seq! y-evs [:signaling :direct-rtc] 4000))))
            (room/trust-direct! rx id-y false)
            (is (= [:signaling :direct-rtc :signaling] (a/<! (wait-transport-seq! x-evs [:signaling :direct-rtc :signaling] 4000))))
            (is (= [:signaling :direct-rtc :signaling] (a/<! (wait-transport-seq! y-evs [:signaling :direct-rtc :signaling] 4000))))
            (a/<! (a/timeout 700))
            (room/trust-direct! rx id-y true)
            (is (= [:signaling :direct-rtc :signaling :direct-rtc]
                   (a/<! (wait-transport-seq! x-evs [:signaling :direct-rtc :signaling :direct-rtc] 4000))))
            (is (= [:signaling :direct-rtc :signaling :direct-rtc]
                   (a/<! (wait-transport-seq! y-evs [:signaling :direct-rtc :signaling :direct-rtc] 4000))))
            (room/leave! rx)
            (room/leave! ry)
            (id/close! sec)))
        (cfg/close! c)
        ((:close! relay))
        (done)))))

(defn- destroy-socks! [fwd-socks]
  (doseq [^js s @fwd-socks]
    (try (.destroy s) (catch :default _ nil)))
  (reset! fwd-socks #{}))

(defn- start-blackhole-fwd! [target-port blackhole? fwd-socks]
  (js/Promise.
    (fn [resolve _]
      (let [^js net (js/require "node:net")
            ^js fwd (.createServer net
                                   (fn [^js client]
                                     (let [^js up (.connect net target-port "127.0.0.1")]
                                       (swap! fwd-socks conj client up)
                                       (.on client "data" (fn [d] (when-not @blackhole? (.write up d))))
                                       (.on up "data" (fn [d] (when-not @blackhole? (.write client d))))
                                       (.on client "error" (fn [_] nil))
                                       (.on up "error" (fn [_] nil))
                                       (.on client "close" (fn [] (swap! fwd-socks disj client) (.destroy up)))
                                       (.on up "close" (fn [] (swap! fwd-socks disj up) (.destroy client))))))]
        (.listen fwd 0 "127.0.0.1" #(resolve fwd))))))

(deftest silent-relay-wake-probe-and-fifo-events-and-dskey-rotation
  (async done
    (a/go
      (let [relay (a/<! (let [ch (a/chan 1)] (.then (start-relay! (constantly nil)) #(do (a/put! ch %) (a/close! ch))) ch))
            target-port (js/Number (.-port (js/URL. (:url relay))))
            blackhole? (atom false)
            fwd-socks (atom #{})
            ^js fwd (a/<! (let [ch (a/chan 1)] (.then (start-blackhole-fwd! target-port blackhole? fwd-socks) #(do (a/put! ch %) (a/close! ch))) ch))
            fwd-url (str "ws://127.0.0.1:" (.-port (.address fwd)) "/ws")
            c (cfg/namespace-config "org.example.cljs-v014/v1")
            sec (id/generate-secret)
            ra (:room (a/<! (room/join {:ws-url fwd-url :config c :secret sec :ip-privacy :ws-only
                                        :ping-timeout-ms 500 :wake-probe-timeout-ms 250})))
            rb (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :ip-privacy :ws-only})))
            reconn-ch (a/chan 16)
            rejoin-ch (a/chan 16)
            a-verify-ch (a/chan 16)
            b-msg-ch (a/chan 1)]
        (room/subscribe! ra (fn [e]
                              (when (and (= :connection-status (:type e))
                                         (= :reconnecting (get-in e [:status :state])))
                                (a/put! reconn-ch true))
                              (when (and (= :connection-status (:type e))
                                         (= :joined (get-in e [:status :state])))
                                (a/put! rejoin-ch true))
                              (when (and (= :peer-verified (:type e))
                                         (= (:peer-id e) (room/peer-id rb)))
                                (a/put! a-verify-ch true))))
        (room/subscribe! rb (fn [e]
                              (when (and (= :message (:type e))
                                         (= "wake" (get-in e [:payload "after"])))
                                (a/put! b-msg-ch true))))
        (a/alts! [a-verify-ch (a/timeout 4000)])
        ;; Drain initial joined status
        (loop [] (when (a/poll! rejoin-ch) (recur)))
        (loop [] (when (a/poll! a-verify-ch) (recur)))
        ;; 1a) Passive ping timeout WITHOUT wake! (ping-timeout-ms=500 => ping-interval=1000)
        (reset! blackhole? true)
        (let [[v _] (a/alts! [reconn-ch (a/timeout 3500)])]
          (is (true? v) "passive ping watchdog must detect silent blackholed relay"))
        (reset! blackhole? false)
        (let [[v _] (a/alts! [rejoin-ch (a/timeout 4000)])]
          (is (true? v) "must rejoin passively once blackhole lifts"))
        (let [[v _] (a/alts! [a-verify-ch (a/timeout 4000)])]
          (is (true? v) "must re-verify peer after passive rejoin"))
        ;; Drain any extra status events before active wake! probe
        (loop [] (when (a/poll! reconn-ch) (recur)))
        (loop [] (when (a/poll! rejoin-ch) (recur)))
        (loop [] (when (a/poll! a-verify-ch) (recur)))
        ;; 1b) Active wake! probe detects silent blackhole quickly
        (reset! blackhole? true)
        (a/<! (room/wake! ra))
        (let [[v _] (a/alts! [reconn-ch (a/timeout 2500)])]
          (is (true? v) "wake! must detect silent blackholed relay"))
        (reset! blackhole? false)
        (let [[v _] (a/alts! [rejoin-ch (a/timeout 4000)])]
          (is (true? v) "must rejoin once blackhole lifts"))
        (let [[v _] (a/alts! [a-verify-ch (a/timeout 4000)])]
          (is (true? v) "must re-verify peer after active wake rejoin"))
        (room/send-msg-to! ra (room/peer-id rb) {"after" "wake"})
        (let [[v _] (a/alts! [b-msg-ch (a/timeout 4000)])]
          (is (true? v) "message after wake recovery must arrive"))
        (room/leave! ra)
        (room/leave! rb)
        (id/close! sec)

        ;; 2) Slow consumer FIFO causal ordering across disconnect + reconnect with same peer-id
        (let [sec2 (id/generate-secret)
              fixed-b "000000000000000000000000000000b4"
              ra2 (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec2 :ip-privacy :ws-only})))
              a2-pid (room/peer-id ra2)
              rb-reconn (:room (a/<! (room/join {:ws-url fwd-url :config c :secret sec2 :peer-id fixed-b :ip-privacy :ws-only})))
              b-verify-ch (a/chan 16)]
          (room/subscribe! rb-reconn (fn [e]
                                       (when (and (= :peer-verified (:type e))
                                                  (= (:peer-id e) a2-pid))
                                         (a/put! b-verify-ch true))))
          (let [[v _] (a/alts! [b-verify-ch (a/timeout 4000)])]
            (is (true? v) "rb must verify ra2 before first burst"))
          (a/<! (a/timeout 50))
          (room/send-msg! rb-reconn {"seq" 1})
          (room/send-msg! rb-reconn {"seq" 2})
          (a/<! (a/timeout 150))
          (destroy-socks! fwd-socks)
          (a/<! (a/timeout 100))
          (loop [] (when (a/poll! b-verify-ch) (recur)))
          (a/<! (room/wake! rb-reconn))
          (let [[v _] (a/alts! [b-verify-ch (a/timeout 4000)])]
            (is (true? v) "rb must re-verify ra2 after reconnect"))
          (a/<! (a/timeout 50))
          (room/send-msg! rb-reconn {"seq" 3})
          (a/<! (a/timeout 200))
          (let [evs (loop [acc []]
                      (if-let [e (a/poll! (:events ra2))]
                        (recur (cond
                                 (and (= :peer-verified (:type e)) (= (:peer-id e) fixed-b)) (conj acc :V)
                                 (and (= :peer-left (:type e)) (= (:peer-id e) fixed-b)) (conj acc :L)
                                 (= :message (:type e)) (conj acc (keyword (str "M" (get-in e [:payload "seq"]))))
                                 :else acc))
                        acc))]
            (is (= [:V :M1 :M2 :L :V :M3] evs)))
          (room/leave! ra2)
          (room/leave! rb-reconn)
          (id/close! sec2))

        ;; 3) dskey rotation over DataChannel with skey_rotate_frames = 2 delivers 8/8 binary frames
        (let [sec3 (id/generate-secret)
              id-a "000000000000000000000000000000a6"
              id-b "000000000000000000000000000000b6"
              hub (atom {})
              mk (fn [owner]
                   (fn [{:keys [peer-id]}]
                     (let [cbs (atom nil)
                           paired (atom nil)
                           closed? (atom false)
                           entry {:cbs cbs :paired paired :closed? closed?}]
                       (swap! hub assoc [owner peer-id] entry)
                       {:register! (fn [m] (reset! cbs m))
                        :create-offer! (fn [] (js/setTimeout #(when-not @closed? (when-let [f (:on-local-offer @cbs)] (f retrust-offer-sdp))) 0))
                        :create-answer! (fn [_]
                                          (when-let [other (get @hub [peer-id owner])]
                                            (reset! paired other)
                                            (reset! (:paired other) entry))
                                          (when-let [f (:on-local-answer @cbs)] (f retrust-ans-sdp))
                                          (js/setTimeout #(do (when-let [f (:on-dc-open @cbs)] (f))
                                                              (when-let [o @paired]
                                                                (when-let [of (:on-dc-open @(:cbs o))] (of)))) 20))
                        :send-text! (fn [t] (js/setTimeout #(when-let [o @paired] (when-let [f (:on-dc-text @(:cbs o))] (f t))) 1))
                        :send-binary! (fn [b] (js/setTimeout #(when-let [o @paired] (when-let [f (:on-dc-binary @(:cbs o))] (f b))) 1))
                        :close! (fn [] (reset! closed? true))})))
              ra3 (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec3 :peer-id id-a
                                           :ip-privacy :trusted-direct :limits {:skey_rotate_frames 2}
                                           :rtc-factory (mk id-a) :allows-direct? (fn [_ _] true)})))
              rb3 (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec3 :peer-id id-b
                                           :ip-privacy :trusted-direct :limits {:skey_rotate_frames 2}
                                           :rtc-factory (mk id-b) :allows-direct? (fn [_ _] true)})))
              got-bins (atom [])]
          (room/subscribe! rb3 (fn [e] (when (= :binary (:type e)) (swap! got-bins conj (first (:data e))))))
          (a/<! (a/timeout 400))
          (dotimes [i 8]
            (room/send-binary-to! ra3 id-b (vec (repeat 10 i))))
          (a/<! (a/timeout 400))
          (is (= [0 1 2 3 4 5 6 7] @got-bins))
          (room/leave! ra3)
          (room/leave! rb3)
          (id/close! sec3))

        (destroy-socks! fwd-socks)
        (.close fwd)
        (cfg/close! c)
        ((:close! relay))
        (done)))))

(defn- start-zombie-throttle-fwd! [target-port blackhole-first? throttle-bps fwd-socks]
  (js/Promise.
    (fn [resolve _]
      (let [^js net (js/require "node:net")
            conn-id (atom 0)
            ^js fwd (.createServer
                      net
                      (fn [^js client]
                        (let [cid (swap! conn-id inc)
                              ^js up (.connect net target-port "127.0.0.1")
                              q (atom [])
                              draining? (atom false)
                              drain-ref (atom nil)
                              drain! (fn []
                                       (when (and (not @draining?) (seq @q))
                                         (reset! draining? true)
                                         (let [^js chunk (first @q)
                                               bps @throttle-bps]
                                           (swap! q subvec 1)
                                           (cond
                                             (and (= cid 1) @blackhole-first?)
                                             (do (reset! draining? false) (js/setImmediate @drain-ref))
                                             (<= bps 0)
                                             (do (try (.write up chunk) (catch :default _ nil))
                                                 (reset! draining? false)
                                                 (js/setImmediate @drain-ref))
                                             :else
                                             (let [step (.subarray chunk 0 2048)
                                                   rest-buf (.subarray chunk 2048)]
                                               (when (> (.-length rest-buf) 0)
                                                 (swap! q #(into [rest-buf] %)))
                                               (try (.write up step) (catch :default _ nil))
                                               (let [delay-ms (max 1 (js/Math.round (/ (* (.-length step) 1000) bps)))]
                                                 (js/setTimeout (fn [] (reset! draining? false) (@drain-ref)) delay-ms)))))))]
                          (reset! drain-ref drain!)
                          (swap! fwd-socks conj client up)
                          (.on client "data" (fn [d]
                                               (when-not (and (= cid 1) @blackhole-first?)
                                                 (swap! q conj d)
                                                 (drain!))))
                          (.on up "data" (fn [d]
                                           (when-not (and (= cid 1) @blackhole-first?)
                                             (try (.write client d) (catch :default _ nil)))))
                          (.on client "error" (fn [_] nil))
                          (.on up "error" (fn [_] nil))
                          (.on client "close" (fn [] (swap! fwd-socks disj client) (.destroy up)))
                          (.on up "close" (fn [] (swap! fwd-socks disj up) (.destroy client))))))]
        (.listen fwd 0 "127.0.0.1" #(resolve fwd))))))

(deftest zombie-relay-reconnect-and-slow-active-wake
  (async done
    (a/go
      (let [relay (a/<! (start-relay-ch))
            target-port (js/Number (.-port (js/URL. (:url relay))))
            c (cfg/namespace-config "org.example.cljs-v015/v1")
            z-bh (atom false) z-bps (atom 0) z-socks (atom #{})
            ^js z-fwd (a/<! (let [ch (a/chan 1)] (.then (start-zombie-throttle-fwd! target-port z-bh z-bps z-socks) #(do (a/put! ch %) (a/close! ch))) ch))
            z-url (str "ws://127.0.0.1:" (.-port (.address z-fwd)) "/ws")
            s-bh (atom false) s-bps (atom 0) s-socks (atom #{})
            ^js s-fwd (a/<! (let [ch (a/chan 1)] (.then (start-zombie-throttle-fwd! target-port s-bh s-bps s-socks) #(do (a/put! ch %) (a/close! ch))) ch))
            s-url (str "ws://127.0.0.1:" (.-port (.address s-fwd)) "/ws")]
        ;; A) Zombie-relay silent loss: conn #1 blackholed WITHOUT closing either TCP half.
        (let [sec (id/generate-secret)
              fixed-a "000000000000000000000000000000aa"
              id-a (id/from-key-seeds (vec (repeat 32 0x31)) (vec (repeat 32 0x32)))
              id-b (id/from-key-seeds (vec (repeat 32 0x41)) (vec (repeat 32 0x42)))
              ra (:room (a/<! (room/join {:ws-url z-url :config c :secret sec :peer-id fixed-a
                                          :identity id-a :ip-privacy :ws-only
                                          :ping-timeout-ms 10000 :wake-probe-timeout-ms 400})))
              rb (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec
                                          :identity id-b :ip-privacy :ws-only})))
              b-pid (room/peer-id rb)
              av (a/chan 8) bv (a/chan 8) bl (a/chan 8) mab (a/chan 4) mba (a/chan 4)]
          (room/subscribe! ra (fn [e]
                                (when (and (= :peer-verified (:type e)) (= (:peer-id e) b-pid)) (a/put! av true))
                                (when (and (= :message (:type e)) (= "b->a" (get-in e [:payload "dir"]))) (a/put! mba true))))
          (room/subscribe! rb (fn [e]
                                (when (and (= :peer-verified (:type e)) (= (:peer-id e) fixed-a)) (a/put! bv true))
                                (when (and (= :peer-left (:type e)) (= (:peer-id e) fixed-a)) (a/put! bl true))
                                (when (and (= :message (:type e)) (= "a->b" (get-in e [:payload "dir"]))) (a/put! mab true))))
          (is (true? (first (a/alts! [av (a/timeout 4000)]))))
          (is (true? (first (a/alts! [bv (a/timeout 4000)]))))
          (loop [] (when (a/poll! av) (recur)))
          (loop [] (when (a/poll! bv) (recur)))
          (reset! z-bh true)
          (a/<! (room/wake! ra))
          (is (true? (first (a/alts! [bl (a/timeout 5000)]))) "B must emit peer-left on silent reconnect")
          (is (true? (first (a/alts! [bv (a/timeout 5000)]))) "B must re-verify A under same peer-id")
          (is (true? (first (a/alts! [av (a/timeout 5000)]))) "A must re-verify B")
          (room/send-msg-to! ra b-pid {"dir" "a->b"})
          (room/send-msg-to! rb fixed-a {"dir" "b->a"})
          (is (true? (first (a/alts! [mab (a/timeout 4000)]))))
          (is (true? (first (a/alts! [mba (a/timeout 4000)]))))
          (room/leave! ra) (room/leave! rb) (id/close! sec))
        ;; B) Slow active link (~125 KB/s): queueing 20 x 30 KB binary frames + wake! must NOT drop.
        (let [sec (id/generate-secret)
              ra (:room (a/<! (room/join {:ws-url s-url :config c :secret sec :ip-privacy :ws-only
                                          :ping-timeout-ms 10000 :wake-probe-timeout-ms 1200})))
              rb (:room (a/<! (room/join {:ws-url (:url relay) :config c :secret sec :ip-privacy :ws-only})))
              a-pid (room/peer-id ra) b-pid (room/peer-id rb)
              av (a/chan 8) bv (a/chan 8)
              dropped? (atom false)
              seen (atom #{})]
          (room/subscribe! ra (fn [e]
                                (when (and (= :peer-verified (:type e)) (= (:peer-id e) b-pid)) (a/put! av true))
                                (when (and (= :connection-status (:type e)) (= :reconnecting (get-in e [:status :state])))
                                  (reset! dropped? true))))
          (room/subscribe! rb (fn [e]
                                (when (and (= :peer-verified (:type e)) (= (:peer-id e) a-pid)) (a/put! bv true))
                                (when (and (= :binary (:type e)) (= 30000 (count (:data e))))
                                  (swap! seen conj (first (:data e))))))
          (is (true? (first (a/alts! [av (a/timeout 4000)]))))
          (is (true? (first (a/alts! [bv (a/timeout 4000)]))))
          (reset! s-bps 125000)
          (dotimes [i 20]
            (room/send-binary-to! ra b-pid (vec (repeat 30000 i))))
          (a/<! (a/timeout 350))
          (a/<! (room/wake! ra))
          (let [dl (+ (js/Date.now) 20000)]
            (loop []
              (when (and (< (count @seen) 20) (< (js/Date.now) dl))
                (a/<! (a/timeout 50))
                (recur))))
          (is (false? @dropped?) "wake! must NOT drop an active slow socket")
          (is (= 20 (count @seen)) "all 20/20 30KB binary messages must arrive")
          (room/leave! ra) (room/leave! rb) (id/close! sec))
        (destroy-socks! z-socks) (.close z-fwd)
        (destroy-socks! s-socks) (.close s-fwd)
        (cfg/close! c) ((:close! relay))
        (done)))))

(deftest close-shut-window-and-rate-limit-ping-drop-recovery
  (async done
    (let [WS (js/require "ws")
          ^js wss (new (.-WebSocketServer WS) #js {:host "127.0.0.1" :port 0})
          rooms (atom {})
          hold-pong (atom false)
          rl-drops (atom 0)
          rl-once (atom false)
          target-pid (atom "")
          closed-pids (atom #{})]
      (.on wss "connection"
           (fn [^js ws]
             (let [joined (atom nil)]
               (.on ws "message"
                    (fn [data]
                      (let [^js msg (try (.parse js/JSON (.toString data "utf8")) (catch :default _ nil))]
                        (when msg
                          (case (.-t msg)
                            "join"
                            (let [rm (.-room msg)
                                  pr (.-peer msg)
                                  existing (vec (keys (get @rooms rm {})))]
                              (doseq [[_ ^js pws] (get @rooms rm {})]
                                (try (.send pws (.stringify js/JSON #js {:t "peer-joined" :peer pr})) (catch :default _ nil)))
                              (swap! rooms assoc-in [rm pr] ws)
                              (reset! joined {:room rm :peer pr})
                              (.send ws (.stringify js/JSON #js {:t "peers" :peers (clj->js existing)})))
                            "signal"
                            (when-let [{:keys [room peer]} @joined]
                              (cond
                                (and @rl-once (= peer @target-pid))
                                (do (reset! rl-once false)
                                    (reset! rl-drops 3)
                                    (.send ws (.stringify js/JSON #js {:t "error" :code "rate-limited"})))
                                (and (pos? @rl-drops) (= peer @target-pid))
                                nil
                                :else
                                (when-let [^js tgt (get-in @rooms [room (.-to msg)])]
                                  (.send tgt (.stringify js/JSON #js {:t "signal" :from peer :payload (.-payload msg)})))))
                            "ping"
                            (cond
                              @hold-pong nil
                              (and (pos? @rl-drops) (= (:peer @joined) @target-pid))
                              (swap! rl-drops dec)
                              :else
                              (.send ws (.stringify js/JSON #js {:t "pong"})))
                            "leave" (.close ws)
                            nil)))))
               (.on ws "close"
                    (fn []
                      (when-let [{:keys [room peer]} @joined]
                        (swap! closed-pids conj peer)
                        (swap! rooms update room dissoc peer)
                        (doseq [[_ ^js pws] (get @rooms room {})]
                          (try (.send pws (.stringify js/JSON #js {:t "peer-left" :peer peer})) (catch :default _ nil)))))))))
      (a/go
        (let [ready (a/promise-chan)]
          (.once wss "listening" #(a/put! ready true))
          (a/<! ready))
        (let [url (str "ws://127.0.0.1:" (.-port (.address wss)) "/ws")
              c (cfg/namespace-config "ap2p-rl-close-cljs/v1")]
          ;; 1) close! immediately after queueing >100 KiB while ACK window is shut.
          (let [sec (id/generate-secret)
                ra (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only})))
                rb (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only})))
                a-pid (room/peer-id ra) b-pid (room/peer-id rb)
                av (a/chan 8) bv (a/chan 8)]
            (room/subscribe! ra #(when (and (= :peer-verified (:type %)) (= (:peer-id %) b-pid)) (a/put! av true)))
            (room/subscribe! rb #(when (and (= :peer-verified (:type %)) (= (:peer-id %) a-pid)) (a/put! bv true)))
            (is (true? (first (a/alts! [av (a/timeout 4000)]))))
            (is (true? (first (a/alts! [bv (a/timeout 4000)]))))
            (reset! hold-pong true)
            (dotimes [i 6] (room/send-binary-to! ra b-pid (vec (repeat 30000 i))))
            (room/leave! ra)
            (let [dl (+ (js/Date.now) 2000)]
              (loop []
                (when (and (not (contains? @closed-pids a-pid)) (< (js/Date.now) dl))
                  (a/<! (a/timeout 20))
                  (recur))))
            (is (contains? @closed-pids a-pid) "leave! must close socket promptly even with shut ACK window")
            (room/leave! rb) (id/close! sec))
          ;; 2) rate-limited + silent ping drops must not stall throughput or break wake!.
          (reset! hold-pong false)
          (let [sec (id/generate-secret)
                ra (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only
                                            :ping-timeout-ms 10000 :wake-probe-timeout-ms 1500})))
                rb (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only})))
                a-pid (room/peer-id ra) b-pid (room/peer-id rb)
                av (a/chan 8) bv (a/chan 8)
                dropped? (atom false)
                got (atom #{})]
            (reset! target-pid a-pid)
            (room/subscribe! ra (fn [e]
                                  (when (and (= :peer-verified (:type e)) (= (:peer-id e) b-pid)) (a/put! av true))
                                  (when (and (= :connection-status (:type e)) (= :reconnecting (get-in e [:status :state])))
                                    (reset! dropped? true))))
            (room/subscribe! rb (fn [e]
                                  (when (and (= :peer-verified (:type e)) (= (:peer-id e) a-pid)) (a/put! bv true))
                                  (when (and (= :binary (:type e)) (= 20000 (count (:data e))))
                                    (swap! got conj (first (:data e))))))
            (is (true? (first (a/alts! [av (a/timeout 4000)]))))
            (is (true? (first (a/alts! [bv (a/timeout 4000)]))))
            (let [primed (a/chan 1)]
              (room/subscribe! rb #(when (and (= :binary (:type %)) (= 1 (count (:data %)))) (a/put! primed true)))
              (room/send-binary-to! ra b-pid [99])
              (is (true? (first (a/alts! [primed (a/timeout 3000)])))))
            (reset! rl-once true)
            (dotimes [i 5] (room/send-binary-to! ra b-pid (vec (repeat 20000 i))))
            (a/<! (a/timeout 400))
            (reset! rl-drops 0)
            (a/<! (room/wake! ra))
            (dotimes [i 7] (room/send-binary-to! ra b-pid (vec (repeat 20000 (+ i 5)))))
            (let [dl (+ (js/Date.now) 5000)]
              (loop []
                (when (and (< (count @got) 7) (< (js/Date.now) dl))
                  (a/<! (a/timeout 50))
                  (recur))))
            (is (false? @dropped?) "wake! must NOT tear down socket after rate-limited ping drops")
            (is (>= (count @got) 7) "expected post-recovery throughput")
            (room/leave! ra) (room/leave! rb) (id/close! sec))
          ;; 3) Relay-initiated close while rl-waiting is active must dispose timers/queues cleanly.
          (let [sec (id/generate-secret)
                ra (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only :auto-reconnect false})))
                rb (:room (a/<! (room/join {:ws-url url :config c :secret sec :ip-privacy :ws-only :auto-reconnect false})))
                a-pid (room/peer-id ra) b-pid (room/peer-id rb)
                av (a/chan 8) bv (a/chan 8)
                rl-ev (a/chan 4)
                closed-ev (a/chan 4)]
            (reset! target-pid a-pid)
            (room/subscribe! ra (fn [e]
                                  (when (and (= :peer-verified (:type e)) (= (:peer-id e) b-pid)) (a/put! av true))
                                  (when (and (= :relay-error (:type e)) (= "rate-limited" (:code e))) (a/put! rl-ev true))
                                  (when (= :ws-closed (:type e)) (a/put! closed-ev true))))
            (room/subscribe! rb #(when (and (= :peer-verified (:type %)) (= (:peer-id %) a-pid)) (a/put! bv true)))
            (is (true? (first (a/alts! [av (a/timeout 4000)]))))
            (is (true? (first (a/alts! [bv (a/timeout 4000)]))))
            (reset! rl-once true)
            (room/send-binary-to! ra b-pid (vec (repeat 20000 1)))
            (is (true? (first (a/alts! [rl-ev (a/timeout 3000)]))))
            (doseq [^js cl (array-seq (js/Array.from (.-clients wss)))]
              (try (.close cl) (catch :default _ nil)))
            (is (true? (first (a/alts! [closed-ev (a/timeout 4000)]))))
            (a/<! (a/timeout 700))
            (is (contains? @closed-pids a-pid) "relay-closed rl-waiting socket must close cleanly")
            (room/leave! ra) (room/leave! rb) (id/close! sec))
          (cfg/close! c))
        (doseq [^js cl (array-seq (js/Array.from (.-clients wss)))]
          (try (.terminate cl) (catch :default _ nil)))
        (let [closed (a/promise-chan)]
          (.close wss #(a/put! closed true))
          (a/<! closed))
        (done)))))
