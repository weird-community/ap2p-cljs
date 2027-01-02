(ns ap2p.impl.interop-main
  "CLI peer for interop/matrix.sh matching the 7-SDK TCP DataChannel contract."
  (:require [clojure.core.async :as a]
            [clojure.string :as str]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]
            [ap2p.session :as sess]
            [ap2p.impl.wasm :as w]))

(def ^:private dtls-fp
  "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F")

(defn- arg [args name]
  (let [flag (str "--" name)
        idx (.indexOf (to-array args) flag)]
    (when (neg? idx) (throw (ex-info (str "missing flag " flag) {})))
    (nth args (inc idx))))

(defn- bin-payload []
  (mapv #(bit-and 0xff (+ (* % 17) 0x42)) (range 512)))

(defn- chunk-payload []
  (mapv #(bit-and 0xff (+ (* % 37) 13)) (range 70000)))

(defn- write-json! [path m]
  (let [fs (js/require "node:fs")]
    (.writeFileSync fs path (.stringify js/JSON (clj->js m) nil 2) "utf8")))

(defn- make-sdp [role port]
  (str "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.10\r\n"
       "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 " dtls-fp "\r\n"
       "a=setup:" role "\r\na=mid:0\r\na=sctp-port:" port "\r\n"))

(defn- maybe-fire-ready! [stats]
  (when (and (:dc-open? @stats) (:peer-verified? @stats) (not (:bundle-sent? @stats)) (:on-ready @stats))
    (let [f (:on-ready @stats)]
      (swap! stats assoc :bundle-sent? true :on-ready nil)
      (f))))

(defn- make-tcp-dc-factory [stats]
  (let [net (js/require "node:net")]
    (fn [_opts]
      (let [cbs (atom {})
            sock-ref (atom nil)
            srv-ref (atom nil)
            closed? (atom false)
            buf-ref (atom (js/Buffer.alloc 0))
            write-frame (fn [kind data-buf]
                          (when-let [^js s @sock-ref]
                            (when-not @closed?
                              (let [hdr (js/Buffer.alloc 5)]
                                (.writeUInt8 hdr kind 0)
                                (.writeUInt32BE hdr (.-length data-buf) 1)
                                (.write s (js/Buffer.concat #js [hdr data-buf]))))))
            attach! (fn [^js s]
                      (if @closed?
                        (.destroy s)
                        (do
                          (reset! sock-ref s)
                          (when-let [f (:on-dc-open @cbs)] (f))
                          (swap! stats assoc :dc-open? true)
                          (maybe-fire-ready! stats)
                          (.on s "data" (fn [chunk]
                                          (swap! buf-ref #(js/Buffer.concat #js [% chunk]))
                                          (loop []
                                            (let [^js b @buf-ref]
                                              (when (>= (.-length b) 5)
                                                (let [kind (.readUInt8 b 0)
                                                      ln (.readUInt32BE b 1)]
                                                  (when (>= (.-length b) (+ 5 ln))
                                                    (let [payload (.subarray b 5 (+ 5 ln))]
                                                      (reset! buf-ref (.subarray b (+ 5 ln)))
                                                      (if (zero? kind)
                                                        (do (swap! stats update :text-frames inc)
                                                            (when-let [f (:on-dc-text @cbs)] (f (.toString payload "utf8"))))
                                                        (do (swap! stats update :binary-frames inc)
                                                            (when-let [f (:on-dc-binary @cbs)] (f (vec (array-seq (js/Uint8Array. payload)))))))
                                                      (recur)))))))))
                          (.on s "close" (fn [] (when-let [f (:on-dc-closed @cbs)] (f))))
                          (.on s "error" (fn [_])))))]
        {:register! (fn [m] (reset! cbs m))
         :create-offer! (fn []
                          (let [^js srv (.createServer net (fn [c]
                                                             (when-let [^js sr @srv-ref] (.close sr))
                                                             (attach! c)))]
                            (reset! srv-ref srv)
                            (.listen srv 0 "127.0.0.1"
                                     (fn []
                                       (let [port (.-port (.address srv))]
                                         (when-let [f (:on-local-offer @cbs)] (f (make-sdp "actpass" port)))
                                         (when-let [f (:on-local-ice @cbs)]
                                           (f {:candidate "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host" :sdp-mid "0" :sdp-mline-index 0})
                                           (f {:candidate "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321" :sdp-mid "0" :sdp-mline-index 0})))))))
         :create-answer! (fn [remote-sdp]
                           (when (or (str/includes? remote-sdp "192.0.2.10")
                                     (not (str/includes? remote-sdp "c=IN IP4 0.0.0.0")))
                             (throw (ex-info (str "leaked IP in remote offer SDP: " remote-sdp) {})))
                           (let [m (re-find #"a=sctp-port:(\d+)" remote-sdp)
                                 port (js/parseInt (second m) 10)
                                 c-ref (atom nil)
                                 ^js c (.connect net port "127.0.0.1"
                                                 (fn []
                                                   (when-let [f (:on-local-answer @cbs)] (f (make-sdp "active" port)))
                                                   (when-let [f (:on-local-ice @cbs)]
                                                     (f {:candidate "candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host" :sdp-mid "0" :sdp-mline-index 0})
                                                     (f {:candidate "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322" :sdp-mid "0" :sdp-mline-index 0}))
                                                   (attach! @c-ref)))]
                             (reset! c-ref c)
                             (.on c "error" (fn [_]))))
         :set-remote-answer! (fn [remote-sdp]
                               (when (or (str/includes? remote-sdp "192.0.2.10")
                                         (not (str/includes? remote-sdp "c=IN IP4 0.0.0.0")))
                                 (throw (ex-info "leaked IP in remote answer SDP" {}))))
         :add-ice-candidate! (fn [cand]
                               (when-let [cs (:candidate cand)]
                                 (when (or (str/includes? cs "192.0.2.10") (str/includes? cs "typ host"))
                                   (throw (ex-info (str "unscrubbed ICE candidate: " cs) {})))))
         :send-text! (fn [txt] (write-frame 0 (js/Buffer.from txt "utf8")))
         :send-binary! (fn [bs] (write-frame 1 (js/Buffer.from (js/Uint8Array.from (clj->js bs)))))
         :close! (fn []
                   (reset! closed? true)
                   (when-let [^js s @sock-ref] (.end s))
                   (when-let [^js sr @srv-ref] (.close sr)))}))))

(defn main [& _]
  (let [args (vec (drop 2 (array-seq (.-argv js/process))))
        role (arg args "role")
        url (str/replace (arg args "url") #"/+$" "")
        host (arg args "host")
        ns-str (arg args "namespace")
        ch-label (arg args "channel-label")
        sec-b64 (arg args "secret")
        out-file (arg args "out")
        label (arg args "label")
        c (cfg/namespace-config ns-str {:channel-label ch-label})
        sec (id/secret-from-b64url sec-b64)
        ident (id/generate-identity c)
        my-fp (id/fingerprint ident)
        my-bundle (sess/generate-bundle)
        my-bid (sess/sign-bundle my-bundle ident c)
        my-pub-b64 (sess/public-bundle->b64url my-bundle my-bid)
        stats (atom {:text-frames 0 :binary-frames 0 :dc-open? false :peer-verified? false :bundle-sent? false :on-ready nil})
        ws-url (str (-> url (str/replace #"^http:" "ws:") (str/replace #"^https:" "wss:")) "/ws")
        context "interop-session/v1"
        timeout-ch (a/timeout 25000)]
    (a/go
      (let [jr (a/<! (room/join {:ws-url ws-url
                                 :host-header host
                                 :config c
                                 :secret sec
                                 :identity ident
                                 :ip-privacy :trusted-direct
                                 :has-turn? true
                                 :rtc-factory (make-tcp-dc-factory stats)}))]
        (when (:error jr)
          (.error js/console "join failed:" (:error jr))
          (.exit js/process 1))
        (let [r (:room jr)
              ev-ch (room/events-chan r)
              m (mbx/connect {:base-url url
                              :host-header host
                              :config c
                              :secret sec
                              :rotation {:mode :daily-utc :lookback-days 1}})]
          (try
            (if (= role "sender")
              (loop [peer-fp nil, s nil, safety "", sent-data? false]
                (let [[ev port] (a/alts! [ev-ch timeout-ch])]
                  (when (or (= port timeout-ch) (nil? ev))
                    (throw (ex-info "sender timeout" {})))
                  (case (:type ev)
                    :peer-verified
                    (recur (:identity ev) s safety sent-data?)
                    :message
                    (let [p (:payload ev)]
                      (case (get p "t")
                        "bundle"
                        (do
                          (when-not sent-data?
                            (let [dr (a/<! (mbx/deposit! m {"kind_tag" "mailbox" "from" label}))]
                              (when (:error dr) (throw (ex-info (str "mbx deposit: " (:error dr)) {}))))
                            (room/send-msg! r {"t" "msg" "from" label})
                            (room/send-bytes! r (bin-payload))
                            (room/send-bytes! r (chunk-payload())))
                          (let [pb (sess/public-bundle-from-b64url (get p "b"))
                                s1-sess (sess/begin c my-bundle pb context my-bid)
                                s1 (sess/seal! s1-sess (w/utf8->vec (str "pq-start-" label)) {:their-bundle pb :context context})
                                sn (sess/safety-number s1-sess)]
                            (room/send-msg! r {"t" "s1" "env" (w/bytes->b64 s1)})
                            (recur peer-fp s1-sess sn true)))
                        "s2"
                        (let [out (sess/open! s (w/b64->vec (get p "env")))]
                          (when (not= :opened (:status out))
                            (throw (ex-info (str "bad s2 outcome: " (:status out)) {})))
                          (let [txt (w/vec->utf8 (:plaintext out))]
                            (when-not (str/starts-with? txt "pq-reply-")
                              (throw (ex-info (str "bad s2 text: " txt) {}))))
                          (when-not peer-fp (throw (ex-info "peer identity missing" {})))
                          (write-json! out-file {:role "sender"
                                                 :label label
                                                 :self_fp_hex (:hex my-fp)
                                                 :self_fp_emoji (:emoji my-fp)
                                                 :peer_fp_hex (:hex peer-fp)
                                                 :peer_fp_emoji (:emoji peer-fp)
                                                 :safety_number safety
                                                 :dc_text_frames (:text-frames @stats)
                                                 :dc_binary_frames (:binary-frames @stats)})
                          (room/leave! r)
                          (.exit js/process 0))
                        (recur peer-fp s safety sent-data?)))
                    (recur peer-fp s safety sent-data?))))
              ;; receiver
              (let [want-bin (bin-payload)
                    want-chunk (chunk-payload)]
                (swap! stats assoc :on-ready #(room/send-msg! r {"t" "bundle" "b" my-pub-b64}))
                (maybe-fire-ready! stats)
                (loop [peer-fp nil, got-msg? false, got-bin? false, got-chunk? false, got-mbx? false, got-s1? false, safety ""]
                  (if (and got-msg? got-bin? got-chunk? got-mbx? got-s1?)
                    (do
                      (when-not peer-fp (throw (ex-info "peer identity missing" {})))
                      (write-json! out-file {:role "receiver"
                                             :label label
                                             :self_fp_hex (:hex my-fp)
                                             :self_fp_emoji (:emoji my-fp)
                                             :peer_fp_hex (:hex peer-fp)
                                             :peer_fp_emoji (:emoji peer-fp)
                                             :safety_number safety
                                             :dc_text_frames (:text-frames @stats)
                                             :dc_binary_frames (:binary-frames @stats)})
                      (let [wait-ch (a/timeout 500)]
                        (loop []
                          (let [[wev wport] (a/alts! [ev-ch wait-ch])]
                            (when (and (not= wport wait-ch)
                                       (some? wev)
                                       (not (#{:peer-left :ws-closed} (:type wev))))
                              (recur)))))
                      (room/leave! r)
                      (.exit js/process 0))
                    (let [[ev port] (a/alts! [ev-ch timeout-ch])]
                      (when (or (= port timeout-ch) (nil? ev))
                        (throw (ex-info "receiver timeout" {})))
                      (case (:type ev)
                        :peer-verified
                        (do
                          (swap! stats assoc :peer-verified? true)
                          (maybe-fire-ready! stats)
                          (recur (:identity ev) got-msg? got-bin? got-chunk? got-mbx? got-s1? safety))
                        :message
                        (let [p (:payload ev)]
                          (case (get p "t")
                            "msg"
                            (let [found? (loop [i 0]
                                           (if (>= i 20)
                                             false
                                             (let [pr (a/<! (mbx/poll! m))]
                                               (if (some #(= "mailbox" (get-in % ["payload" "kind_tag"])) (:messages pr))
                                                 true
                                                 (do (a/<! (a/timeout 100)) (recur (inc i)))))))]
                              (when-not found? (throw (ex-info "missing mailbox deposit" {})))
                              (recur peer-fp true got-bin? got-chunk? true got-s1? safety))
                            "s1"
                            (let [acc (sess/accept c my-bundle (w/b64->vec (get p "env")) context my-bid)]
                              (when-not acc (throw (ex-info "failed to accept s1" {})))
                              (let [txt (w/vec->utf8 (:plaintext acc))]
                                (when-not (str/starts-with? txt "pq-start-")
                                  (throw (ex-info (str "bad s1 text: " txt) {}))))
                              (let [rs (:session acc)
                                    sn (sess/safety-number rs)]
                                (sess/prepare-responder-turn! rs)
                                (let [s2 (sess/seal! rs (w/utf8->vec (str "pq-reply-" label)) nil)]
                                  (room/send-msg! r {"t" "s2" "env" (w/bytes->b64 s2)}))
                                (recur peer-fp got-msg? got-bin? got-chunk? got-mbx? true sn)))
                            (recur peer-fp got-msg? got-bin? got-chunk? got-mbx? got-s1? safety)))
                        :binary
                        (let [d (:data ev)]
                          (cond
                            (= (count d) (count want-bin))
                            (do (when (not= d want-bin) (throw (ex-info "bin mismatch" {})))
                                (recur peer-fp got-msg? true got-chunk? got-mbx? got-s1? safety))
                            (= (count d) (count want-chunk))
                            (do (when (not= d want-chunk) (throw (ex-info "chunk mismatch" {})))
                                (recur peer-fp got-msg? got-bin? true got-mbx? got-s1? safety))
                            :else (throw (ex-info (str "unexpected bin len " (count d)) {}))))
                        (recur peer-fp got-msg? got-bin? got-chunk? got-mbx? got-s1? safety)))))))
            (catch :default e
              (.error js/console (ex-message e))
              (.exit js/process 1))))))))
