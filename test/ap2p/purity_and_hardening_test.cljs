(ns ap2p.purity-and-hardening-test
  "Verifies recursive Clojure-data purity, redacted pr-str, #fragment scrubbing,
   WebCrypto + 0600 keyfile anti-rollback custody, deterministic handle closing,
   SOCKS5 ATYP=0x03 proxying, and trusted_direct mixed-room isolation."
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [clojure.string :as str]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.invite :as inv]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]
            [ap2p.session :as sess]
            [ap2p.impl.wasm :as w]))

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

(defn- node-fs-mkdtemp [prefix]
  (let [^js fs (js/require "node:fs")
        ^js os (js/require "node:os")
        ^js path (js/require "node:path")]
    (.mkdtempSync fs (.join path (.tmpdir os) prefix))))

(defn- node-key-mode [dir name-str]
  (let [^js fs (js/require "node:fs")
        ^js path (js/require "node:path")
        ^js crypto (js/require "node:crypto")
        key-hash (.digest (.update (.createHash crypto "sha256") name-str "utf8") "hex")
        key-path (.join path dir (str key-hash ".key"))]
    {:path key-path :mode (bit-and 0777 (.-mode (.statSync fs key-path)))}))

(defn- node-chmod! [p mode]
  (let [^js fs (js/require "node:fs")]
    (.chmodSync fs p mode)))

(defn- node-rm-rf! [dir]
  (let [^js fs (js/require "node:fs")]
    (.rmSync fs dir #js {:recursive true :force true})))

(defn- node-close! [^js s]
  (.close s))

(defn- node-send! [^js ws s]
  (.send ws s))

(defn- node-port [^js srv]
  (.-port (.address srv)))

(deftest redacted-printing-purity-and-close-guards
  (let [c (cfg/namespace-config "org.example.cljs-test/v1")
        sec (id/generate-secret)
        ident (id/generate-identity c)
        bundle (sess/generate-bundle)
        fp (id/fingerprint ident)]
    (is (pure-clj? fp))
    (is (pure-clj? (cfg/info c)))
    (is (pure-clj? (id/secret->bytes sec)))
    (doseq [h [sec ident bundle]]
      (is (str/includes? (pr-str h) "<redacted>")))
    (id/close! sec)
    (is (thrown? js/Error (id/secret->b64url sec)))
    (id/close! ident)
    (sess/close! bundle)
    (cfg/close! c)))

(deftest invite-fragment-scrubbing
  (let [sec (id/generate-secret)
        frag (inv/encode-fragment sec "k")
        loc (atom {:href (str "https://app.example.com/room" frag) :hash frag})
        replaced (atom nil)
        hist {:replace-state! (fn [u] (reset! replaced u) (reset! loc {:href u :hash ""}))}
        got (inv/consume-from-location! {:location @loc :history hist :param "k"})]
    (is (some? got))
    (is (= (id/secret->b64url sec) (id/secret->b64url got)))
    (is (= "https://app.example.com/room" @replaced))
    (id/close! got)
    (id/close! sec)))

(deftest webcrypto-and-file-custody-anti-rollback
  (async done
    (a/go
      (let [c (cfg/namespace-config "org.example.custody/v1" {:storage-prefix "acme-cljs-store"})
            alice-b (sess/generate-bundle)
            bob-b (sess/generate-bundle)
            bob-pub (sess/public-bundle bob-b)
            alice (sess/begin c alice-b bob-pub "ctx")
            store (atom {})
            lock-calls (atom 0)
            wc (sess/make-webcrypto-custody c store {:locks (fn [_name f] (swap! lock-calls inc) (js/Promise.resolve (f)))})
            g (sess/make-guard)
            r1 (a/<! (sess/seal-and-save! wc "s1" alice g (w/utf8->vec "m1") {:their-bundle bob-pub :context "ctx"}))
            snap1 (get @store "acme-cljs-store:session:s1")
            r2 (a/<! (sess/seal-and-save! wc "s1" alice g (w/utf8->vec "m2") {:their-bundle bob-pub :context "ctx"}))
            g-info (sess/guard-info g)
            latest (sess/guard-with-expected (:generation g-info) (:save-token g-info))]
        (is (some? (:envelope r1)))
        (is (some? (:envelope r2)))
        (is (>= @lock-calls 2))
        (swap! store assoc "acme-cljs-store:session:s1" snap1)
        (let [rolled (a/<! (sess/load-session! wc "s1" latest))]
          (is (some? (:error rolled))))
        ;; Node 0600 keyfile check
        (let [dir (node-fs-mkdtemp "ap2p-cljs-fc-")]
          (try
            (let [fc (sess/open-file-custody! dir c)
                  g2 (sess/make-guard)
                  sr (a/<! (sess/save-session! fc "s2" alice g2))
                  {:keys [path mode]} (node-key-mode dir "acme-cljs-store")]
              (is (true? (:ok sr)))
              (is (= 0600 mode))
              (node-chmod! path 0644)
              (is (thrown? js/Error (sess/open-file-custody! dir c))))
            (finally (node-rm-rf! dir))))
        (sess/close! latest)
        (sess/close! g)
        (sess/close! alice)
        (sess/close! bob-b)
        (sess/close! alice-b)
        (cfg/close! c)
        (done)))))

(deftest socks5-atyp-domain-proxies-mailbox
  (async done
    (let [net (js/require "node:net")
          saw-domain? (atom false)
          target (.createServer net (fn [^js s]
                                      (.once s "data"
                                             (fn [_]
                                               (let [body "{\"seq\":\"1\"}"]
                                                 (.end s (str "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: " (count body) "\r\nConnection: close\r\n\r\n" body)))))))
          proxy (.createServer net (fn [^js client]
                                     (.once client "data"
                                            (fn [_]
                                              (.write client (js/Buffer.from #js [0x05 0x00]))
                                              (.once client "data"
                                                     (fn [^js req]
                                                       (when (= 0x03 (aget req 3)) (reset! saw-domain? true))
                                                       (let [up-ref (atom nil)
                                                             ^js up (.connect net (.-port (.address target)) "127.0.0.1"
                                                                              (fn []
                                                                                (let [^js u @up-ref]
                                                                                  (.write client (js/Buffer.from #js [0x05 0x00 0x00 0x01 0 0 0 0 0 0]))
                                                                                  (.pipe client u)
                                                                                  (.pipe u client))))]
                                                         (reset! up-ref up)
                                                         (.on up "error" (fn [_] nil)))))))))]
      (.listen target 0 "127.0.0.1"
               (fn []
                 (.listen proxy 0 "127.0.0.1"
                          (fn []
                            (a/go
                              (let [tport (node-port target)
                                    pport (node-port proxy)
                                    c (cfg/namespace-config "org.example.socks/v1")
                                    sec (id/generate-secret)
                                    m (mbx/connect {:base-url (str "http://hidden.example.invalid:" tport)
                                                    :config c
                                                    :secret sec
                                                    :token "tok"
                                                    :proxy (str "socks5://127.0.0.1:" pport)})
                                    res (a/<! (mbx/deposit! m {"via" "socks5"}))]
                                (is (= "1" (:seq res)))
                                (is (true? @saw-domain?))
                                (mbx/close! m)
                                (id/close! sec)
                                (cfg/close! c)
                                (node-close! proxy)
                                (node-close! target)
                                (done))))))))))

(deftest trusted-direct-mixed-room-isolation
  (async done
    (let [WS (js/require "ws")
          WSS (.-WebSocketServer WS)
          ^js wss (WSS. #js {:host "127.0.0.1" :port 0})
          clients (atom {})]
      (.on wss "connection"
           (fn [^js ws]
             (let [my-id (atom "")]
               (.on ws "message"
                    (fn [raw]
                      (let [m (w/parse-json-raw (.toString raw "utf8"))]
                        (case (get m "t")
                          "join" (do
                                   (reset! my-id (get m "peer"))
                                   (.send ws (w/json-str {"t" "peers" "peers" (vec (keys @clients))}))
                                   (doseq [[_ other] @clients]
                                     (.send other (w/json-str {"t" "peer-joined" "peer" @my-id})))
                                   (swap! clients assoc @my-id ws))
                          "signal" (when-let [dest (get @clients (get m "to"))]
                                     (.send dest (w/json-str {"t" "signal" "from" @my-id "payload" (get m "payload")})))
                          nil))))
               (.on ws "close" #(swap! clients dissoc @my-id)))))
      (.once wss "listening"
             (fn []
               (a/go
                 (let [port (node-port wss)
                       ws-url (str "ws://127.0.0.1:" port "/ws")
                       c (cfg/namespace-config "org.example.cljs-iso/v1")
                       sec (id/generate-secret)
                       configs (atom {})
                       make-rtc (fn [owner]
                                  (fn [{:keys [peer-id relay-only?]}]
                                    (swap! configs assoc [owner peer-id] relay-only?)
                                    {}))
                       pa "11111111111111111111111111111111"
                       pb "22222222222222222222222222222222"
                       pc "33333333333333333333333333333333"
                       ra (:room (a/<! (room/join {:ws-url ws-url :config c :secret sec :peer-id pa :has-turn? true :rtc-factory (make-rtc pa)})))
                       rb (:room (a/<! (room/join {:ws-url ws-url :config c :secret sec :peer-id pb :has-turn? true :rtc-factory (make-rtc pb)})))
                       rc (:room (a/<! (room/join {:ws-url ws-url :config c :secret sec :peer-id pc :has-turn? true :rtc-factory (make-rtc pc)})))]
                   (a/<! (a/timeout 200))
                   (is (true? (get @configs [pa pb])))
                   (is (true? (get @configs [pa pc])))
                   (room/trust-direct! ra pb true)
                   (room/trust-direct! rb pa true)
                   (a/<! (a/timeout 200))
                   (is (false? (get @configs [pa pb])))
                   (is (true? (get @configs [pa pc])))
                   (room/leave! ra)
                   (room/leave! rb)
                   (room/leave! rc)
                   (id/close! sec)
                   (cfg/close! c)
                   (node-close! wss)
                   (done))))))))
