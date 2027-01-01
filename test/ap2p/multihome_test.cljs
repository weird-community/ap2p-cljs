(ns ap2p.multihome-test
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.invite :as inv]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]))

(defn- start-relay! []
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
                            :close! (fn []
                                      (js/Promise. (fn [res]
                                                     (doseq [^js c (array-seq (js/Array.from (.-clients wss)))]
                                                       (try (.terminate c) (catch :default _ nil)))
                                                     (.close wss #(res true)))))}))))))))

(defn- start-mailbox! [start-seq]
  (let [http (js/require "node:http")
        online (atom true)
        seq-a (atom start-seq)
        store (atom {})
        server (.createServer http
                              (fn [^js req ^js res]
                                (if-not @online
                                  (do (.writeHead res 503) (.end res))
                                  (let [u (js/URL. (.-url req) "http://127.0.0.1")
                                        path (.-pathname u)
                                        method (.-method req)]
                                    (cond
                                      (and (= method "GET") (= path "/mailbox-credentials"))
                                      (do (.writeHead res 200 #js {"Content-Type" "application/json"})
                                          (.end res (.stringify js/JSON #js {:token "tok-mock" :ttl 3600})))
                                      (and (= method "POST") (.startsWith path "/mailbox/v1/rooms/"))
                                      (let [rm (nth (.split path "/") 4)
                                            chunks (atom [])]
                                        (.on req "data" #(swap! chunks conj %))
                                        (.on req "end"
                                             (fn []
                                               (let [cur (dec (swap! seq-a inc))
                                                     body (js/Buffer.concat (into-array @chunks))]
                                                 (swap! store update rm (fnil conj []) {:seq cur :body body})
                                                 (.writeHead res 201 #js {"Content-Type" "application/json"})
                                                 (.end res (.stringify js/JSON #js {:seq (str cur)}))))))
                                      (and (= method "GET") (.startsWith path "/mailbox/v1/rooms/"))
                                      (let [rm (nth (.split path "/") 4)
                                            after (js/parseInt (or (.get (.-searchParams u) "after") "0") 10)
                                            xs (get @store rm [])
                                            oldest (if (seq xs) (str (:seq (first xs))) "0")
                                            msgs (clj->js (for [{:keys [seq body]} xs :when (> seq after)]
                                                            {:seq (str seq) :payload (.toString body "base64")}))]
                                        (.writeHead res 200 #js {"Content-Type" "application/json"})
                                        (.end res (.stringify js/JSON #js {:oldest_seq oldest :messages msgs})))
                                      :else
                                      (do (.writeHead res 404) (.end res)))))))]
    (js/Promise.
     (fn [resolve]
       (.listen server 0 "127.0.0.1"
                (fn []
                  (resolve {:url (str "http://127.0.0.1:" (.-port (.address server)))
                            :set-online! #(reset! online %)
                            :close! #(js/Promise. (fn [res] (.close server (fn [] (res true)))))})))))))

(deftest multi-invite-fragment-roundtrip-and-scrub
  (let [sec (id/generate-secret)
        eps ["wss://op1.example/ws" "ws://examplehiddenserviceaddress.onion/ws"]
        frag (inv/encode-multi-fragment sec eps "r")
        parsed (inv/parse-multi-fragment frag "r")]
    (is (some? parsed))
    (is (= (id/secret->b64url sec) (id/secret->b64url (:secret parsed))))
    (is (= eps (:endpoints parsed)))
    (id/close! (:secret parsed))
    (let [loc {:href (str "https://app.example/room" frag) :hash frag}
          scrubbed (atom nil)
          hist {:replace-state! #(reset! scrubbed %)}
          got (inv/consume-multi-from-location! {:location loc :history hist :param "r"})]
      (is (= eps (:endpoints got)))
      (is (= "https://app.example/room" @scrubbed))
      (id/close! (:secret got)))
    (id/close! sec)))

(deftest room-striping-failover-and-dedup
  (async done
    (a/go
      (let [c (cfg/namespace-config "org.example.cljs-multi/v1")
            sec (id/generate-secret)
            r1 (a/<! (let [ch (a/chan 1)] (.then (start-relay!) #(do (a/put! ch %) (a/close! ch))) ch))
            r2 (a/<! (let [ch (a/chan 1)] (.then (start-relay!) #(do (a/put! ch %) (a/close! ch))) ch))
            ra (:room (a/<! (room/join {:endpoints [{:ws-url (:url r1)} {:ws-url (:url r2)}]
                                        :config c :secret sec :ip-privacy :ws-only})))
            rb (:room (a/<! (room/join {:endpoints [{:ws-url (:url r1)} {:ws-url (:url r2)}]
                                        :config c :secret sec :ip-privacy :ws-only})))
            rc (:room (a/<! (room/join {:ws-url (:url r2) :config c :secret sec :ip-privacy :ws-only})))
            a-msgs (atom [])
            b-msgs (atom [])
            c-msgs (atom [])
            a-closed? (atom false)]
        (room/subscribe! ra (fn [ev]
                              (when (= :ws-closed (:type ev)) (reset! a-closed? true))
                              (when (= :message (:type ev)) (swap! a-msgs conj (:payload ev)))))
        (room/subscribe! rb #(when (= :message (:type %)) (swap! b-msgs conj (:payload %))))
        (room/subscribe! rc #(when (= :message (:type %)) (swap! c-msgs conj (:payload %))))
        (loop [i 0]
          (when (and (< i 100)
                     (not (and (some #{(room/peer-id rb)} (room/verified-peers ra))
                               (some #{(room/peer-id rc)} (room/verified-peers ra))
                               (some #{(room/peer-id ra)} (room/verified-peers rb))
                               (some #{(room/peer-id ra)} (room/verified-peers rc)))))
            (a/<! (a/timeout 25))
            (recur (inc i))))
        (room/send-msg! ra {"hello" "striped"})
        (a/<! (a/timeout 200))
        (is (= 1 (count (filter #(= "striped" (get % "hello")) @b-msgs))))
        (is (= 1 (count (filter #(= "striped" (get % "hello")) @c-msgs))))
        ((:close! r1))
        (a/<! (a/timeout 150))
        (room/send-msg! rb {"after" 1})
        (a/<! (a/timeout 200))
        (is (= 1 (count (filter #(= 1 (get % "after")) @a-msgs))))
        (is (false? @a-closed?))
        (room/leave! rc)
        (room/leave! rb)
        (room/leave! ra)
        ((:close! r2))
        (id/close! sec)
        (cfg/close! c)
        (done)))))

(deftest mailbox-striping-skewed-clocks-and-failover
  (async done
    (a/go
      (let [c (cfg/namespace-config "org.example.cljs-multi-mbx/v1")
            sec (id/generate-secret)
            m1 (a/<! (let [ch (a/chan 1)] (.then (start-mailbox! 5000000) #(do (a/put! ch %) (a/close! ch))) ch))
            m2 (a/<! (let [ch (a/chan 1)] (.then (start-mailbox! 1) #(do (a/put! ch %) (a/close! ch))) ch))
            sender-both (mbx/connect {:endpoints [{:base-url (:url m1)} {:base-url (:url m2)}]
                                      :config c :secret sec :rotation {:mode :static}})
            sender-m2 (mbx/connect {:base-url (:url m2)
                                    :config c :secret sec :rotation {:mode :static}})
            reader (mbx/connect {:endpoints [{:base-url (:url m1)} {:base-url (:url m2)}]
                                 :config c :secret sec :rotation {:mode :static}})]
        (a/<! (mbx/deposit! sender-both {"msg" "shared"}))
        (let [p1 (:messages (a/<! (mbx/poll! reader)))]
          (is (= 1 (count p1)))
          (is (= "shared" (get-in (first p1) ["payload" "msg"]))))
        (a/<! (mbx/deposit! sender-m2 {"msg" "m2-only"}))
        (let [p2 (:messages (a/<! (mbx/poll! reader)))]
          (is (= 1 (count p2)))
          (is (= "m2-only" (get-in (first p2) ["payload" "msg"]))))
        ((:set-online! m1) false)
        (a/<! (mbx/deposit! sender-both {"msg" "failover"}))
        (let [p3 (:messages (a/<! (mbx/poll! reader)))]
          (is (= 1 (count p3)))
          (is (= "failover" (get-in (first p3) ["payload" "msg"]))))
        (mbx/close! sender-both)
        (mbx/close! sender-m2)
        (mbx/close! reader)
        ((:close! m1))
        ((:close! m2))
        (id/close! sec)
        (cfg/close! c)
        (done)))))

(deftest cover-traffic-emits-wire-chaff-with-zero-spurious-events
  (async done
    (a/go
      (let [WS (js/require "ws")
            ^js wss (new (.-WebSocketServer WS) #js {:host "127.0.0.1" :port 0})
            clients (atom {})
            sig-count (atom 0)
            url (a/<! (let [ch (a/chan 1)]
                        (.once wss "listening"
                               (fn []
                                 (let [port (.-port (.address wss))]
                                   (.on wss "connection"
                                        (fn [^js ws]
                                          (let [pid (atom nil)]
                                            (.on ws "message"
                                                 (fn [data]
                                                   (let [^js msg (try (.parse js/JSON (.toString data "utf8")) (catch :default _ nil))]
                                                     (when msg
                                                       (case (.-t msg)
                                                         "join" (let [p (.-peer msg)
                                                                      existing (vec (keys @clients))]
                                                                  (doseq [[_ ^js o] @clients]
                                                                    (try (.send o (.stringify js/JSON #js {:t "peer-joined" :peer p})) (catch :default _ nil)))
                                                                  (swap! clients assoc p ws)
                                                                  (reset! pid p)
                                                                  (.send ws (.stringify js/JSON #js {:t "peers" :peers (clj->js existing)})))
                                                         "signal" (do (swap! sig-count inc)
                                                                      (when-let [^js target (get @clients (.-to msg))]
                                                                        (.send target (.stringify js/JSON #js {:t "signal" :from @pid :payload (.-payload msg)}))))
                                                         nil)))))
                                            (.on ws "close" #(when @pid (swap! clients dissoc @pid))))))
                                   (a/put! ch (str "ws://127.0.0.1:" port "/ws"))
                                   (a/close! ch))))
                        ch))
            c (cfg/namespace-config "org.example.cljs-cover/v1")
            sec (id/generate-secret)
            {ra :room} (a/<! (room/join {:ws-url url
                                         :config c
                                         :secret sec
                                         :ip-privacy :ws-only
                                         :cover-traffic {:enabled true
                                                         :schedule :steady
                                                         :interval-ms 100
                                                         :jitter-ms 0
                                                         :min-pad-bytes 256
                                                         :max-pad-bytes 512}}))
            {rb :room} (a/<! (room/join {:ws-url url
                                         :config c
                                         :secret sec
                                         :ip-privacy :ws-only}))
            received (atom [])]
        (room/subscribe! rb (fn [ev]
                              (when (#{:message :binary} (:type ev))
                                (swap! received conj ev))))
        (a/<! (a/timeout 650))
        (is (>= @sig-count 6))
        (is (empty? @received))
        (room/send-msg! ra {"real" "cljs-ok"})
        (a/<! (a/timeout 250))
        (is (= 1 (count @received)))
        (is (= "cljs-ok" (get-in (first @received) [:payload "real"])))
        (room/leave! ra)
        (room/leave! rb)
        (id/close! sec)
        (cfg/close! c)
        (doseq [^js cl (array-seq (js/Array.from (.-clients wss)))]
          (try (.terminate cl) (catch :default _ nil)))
        (.close wss #(done))))))
