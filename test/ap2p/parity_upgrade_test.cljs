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
