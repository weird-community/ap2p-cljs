(ns ap2p.media-test
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.media :as media]
            [ap2p.room :as room]))

(defn- start-relay! []
  (let [WS (js/require "ws")
        WSS (.-WebSocketServer WS)
        peers (atom {})
        wss (WSS. #js {:host "127.0.0.1" :port 0})]
    (.on wss "connection"
         (fn [^js ws]
           (let [my-id (atom nil)]
             (.on ws "message"
                  (fn [raw]
                    (let [msg (js/JSON.parse (.toString raw "utf8"))
                          t (.-t msg)]
                      (cond
                        (= t "join")
                        (let [pid (.-peer msg)]
                          (reset! my-id pid)
                          (.send ws (js/JSON.stringify #js {:t "peers" :peers (clj->js (keys @peers))}))
                          (doseq [[_ other] @peers]
                            (.send other (js/JSON.stringify #js {:t "peer-joined" :peer pid})))
                          (swap! peers assoc pid ws))
                        (= t "signal")
                        (when-let [target (get @peers (.-to msg))]
                          (.send target (js/JSON.stringify #js {:t "signal" :from @my-id :payload (.-payload msg)})))
                        (= t "leave")
                        (when @my-id
                          (swap! peers dissoc @my-id)
                          (.close ws))))))
             (.on ws "close"
                  (fn []
                    (when @my-id
                      (swap! peers dissoc @my-id)))))))
    (js/Promise. (fn [resolve]
                   (.once wss "listening"
                          (fn []
                            (resolve {:wss wss
                                      :url (str "ws://127.0.0.1:" (.-port (.address wss)) "/ws")})))))))

(defn- wait-until [pred timeout-ms]
  (let [deadline (+ (js/Date.now) timeout-ms)]
    (js/Promise.
     (fn [resolve reject]
       (letfn [(step []
                 (cond
                   (pred) (resolve true)
                   (>= (js/Date.now) deadline) (reject (js/Error. "timeout"))
                   :else (js/setTimeout step 20)))]
         (step))))))

(deftest cljs-media-worker-and-trusted-direct-policy
  (async done
    (-> (start-relay!)
        (.then (fn [{:keys [wss url]}]
                 (a/go
                   (let [c (cfg/namespace-config "acme.cljs-media/v1")
                         sec (id/generate-secret)
                         id-a (id/generate-identity c)
                         id-b (id/generate-identity c)
                         ra (:room (a/<! (room/join {:ws-url url :config c :secret sec :identity id-a :ip-privacy :trusted-direct :has-turn? false})))
                         rb (:room (a/<! (room/join {:ws-url url :config c :secret sec :identity id-b :ip-privacy :trusted-direct :has-turn? false})))
                         ctrl-a (media/create-transform-controller)
                         ctrl-b (media/create-transform-controller)]
                     (-> (wait-until #(and (some #{(room/peer-id rb)} (room/verified-peers ra))
                                           (some #{(room/peer-id ra)} (room/verified-peers rb)))
                                     5000)
                         (.then (fn [_]
                                  ;; Untrusted peer without TURN is refused for media WebRTC.
                                  (let [pol (room/peer-media-rtc-policy ra (room/peer-id rb))]
                                    (is (false? (:allowed pol)))
                                    (is (true? (:relay-only? pol))))
                                  (room/enable-media! ra true)
                                  (room/enable-media! rb true)
                                  (wait-until #(and (some? (room/inbound-media-key rb (room/peer-id ra)))
                                                    (some? (room/inbound-media-key ra (room/peer-id rb))))
                                              5000)))
                         (.then (fn [_]
                                  (is (= (room/peer-safety-number ra (room/peer-id rb))
                                         (room/peer-safety-number rb (room/peer-id ra))))
                                  (is (= (room/media-safety-number ra)
                                         (room/media-safety-number rb)))
                                  (js/Promise.all #js [(media/set-sender-epoch! ctrl-a 0 (room/outbound-media-key ra))
                                                       (media/set-receiver-epoch! ctrl-b (room/peer-id ra) (room/inbound-media-key rb (room/peer-id ra)) false)])))
                         (.then (fn [_]
                                  (media/process-frame-in-worker ctrl-a :encrypt [1 2 3 4 5 6] {:stream-slot 0})))
                         (.then (fn [ct]
                                  (is (some? ct))
                                  (.then (media/process-frame-in-worker ctrl-b :decrypt ct {:peer-id (room/peer-id ra)})
                                         (fn [pt]
                                           (is (= [1 2 3 4 5 6] pt))
                                           ;; Replay must fail.
                                           (media/process-frame-in-worker ctrl-b :decrypt ct {:peer-id (room/peer-id ra)})))))
                         (.then (fn [dup]
                                  (is (nil? dup))
                                  ;; Cross-interop: WASM sender -> Worker decrypt.
                                  (let [tx (media/make-sender (room/outbound-media-key ra) 1)
                                        ct (media/sender-seal tx [9 8 7 6 5] [] 0)]
                                    (media/close! tx)
                                    (media/process-frame-in-worker ctrl-b :decrypt ct {:peer-id (room/peer-id ra)}))))
                         (.then (fn [pt]
                                  (is (= [9 8 7 6 5] pt))))
                         (.catch (fn [e] (is false (str "unexpected error: " e))))
                         (.finally (fn []
                                     (media/close! ctrl-a)
                                     (media/close! ctrl-b)
                                     (room/leave! ra)
                                     (room/leave! rb)
                                     (id/close! id-a)
                                     (id/close! id-b)
                                     (cfg/close! sec)
                                     (cfg/close! c)
                                     (.close wss done)))))))))))

(deftest cljs-pairwise-media-signal-and-session-rotation
  (async done
    (-> (start-relay!)
        (.then (fn [{:keys [wss url]}]
                 (a/go
                   (let [c (cfg/namespace-config "acme.cljs-media-iso/v1")
                         sec (id/generate-secret)
                         id-a (id/generate-identity c)
                         id-b (id/generate-identity c)
                         id-c (id/generate-identity c)
                         ra (:room (a/<! (room/join {:ws-url url :config c :secret sec :identity id-a :ip-privacy :trusted-direct :has-turn? false})))
                         rb (:room (a/<! (room/join {:ws-url url :config c :secret sec :identity id-b :ip-privacy :trusted-direct :has-turn? false})))
                         rc (:room (a/<! (room/join {:ws-url url :config c :secret sec :identity id-c :ip-privacy :trusted-direct :has-turn? false})))
                         c-seen (atom [])
                         b-seen (atom [])
                         ms-a-ref (atom nil)]
                     ((:subscribe! rc) (fn [ev] (when (#{:binary :media-signal} (:type ev)) (swap! c-seen conj ev))))
                     ((:subscribe! rb) (fn [ev] (when (= :media-signal (:type ev)) (swap! b-seen conj ev))))
                     (-> (wait-until #(and (= 2 (count (room/verified-peers ra)))
                                           (= 2 (count (room/verified-peers rb)))
                                           (= 2 (count (room/verified-peers rc))))
                                     5000)
                         (.then (fn [_]
                                  (room/trust-direct! ra (room/peer-id rb) true)
                                  (room/trust-direct! rb (room/peer-id ra) true)
                                  (wait-until #(and (room/peer-allow-direct? ra (room/peer-id rb))
                                                    (room/peer-allow-direct? rb (room/peer-id ra)))
                                              5000)))
                         (.then (fn [_]
                                  (let [fake-pc (fn [_] #js {:signalingState "stable"
                                                             :onicecandidate nil
                                                             :ontrack nil
                                                             :close (fn [] nil)})
                                        ms1 (media/start-media-session! ra {:pc-factory fake-pc})
                                        _ (reset! ms-a-ref ms1)
                                        _ (is (thrown? js/Error (media/start-media-session! ra {:pc-factory fake-pc})))
                                        k1 (room/outbound-media-key ra)
                                        g1 (media/media-key-gen k1)
                                        _ (media/close! k1)
                                        _ (media/close! ms1)
                                        ms2 (media/start-media-session! ra {:pc-factory fake-pc})
                                        _ (reset! ms-a-ref ms2)
                                        k2 (room/outbound-media-key ra)
                                        g2 (media/media-key-gen k2)]
                                    (media/close! k2)
                                    (is (> g2 g1))
                                    (room/send-media-signal! ra (room/peer-id rb)
                                                             {"kind" "ice"
                                                              "candidate" "candidate:1 1 UDP 2122260223 192.0.2.10 50000 typ host"
                                                              "sdpMid" "0"
                                                              "sdpMLineIndex" 0})
                                    (wait-until #(pos? (count @b-seen)) 5000))))
                         (.then (fn [_]
                                  (js/Promise. (fn [r] (js/setTimeout r 80)))))
                         (.then (fn [_]
                                  (is (zero? (count @c-seen)))
                                  (is (= 1 (count @b-seen)))))
                         (.catch (fn [e] (is false (str "unexpected error: " e))))
                         (.finally (fn []
                                     (when-let [ms @ms-a-ref] (media/close! ms))
                                     (room/leave! ra)
                                     (room/leave! rb)
                                     (room/leave! rc)
                                     (id/close! id-a)
                                     (id/close! id-b)
                                     (id/close! id-c)
                                     (cfg/close! sec)
                                     (cfg/close! c)
                                     (.close wss done)))))))))))
