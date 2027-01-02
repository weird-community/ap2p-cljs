(ns ap2p.impl.transport
  "Internal WebSocket, HTTP, SOCKS5/HTTP CONNECT proxy, DOM #fragment, and
   room/mailbox event loops backed by core.async."
  (:require [clojure.core.async :as a :refer [chan put! close!]]
            [cljs.core.async.impl.protocols :as ap]
            [clojure.string :as str]
            [ap2p.impl.wasm :as w]))

(defn- node? []
  (and (exists? js/process)
       (exists? (.-versions js/process))
       (string? (.-node (.-versions js/process)))))

(defn process-argv []
  (if (node?)
    (vec (drop 2 (array-seq (.-argv js/process))))
    []))

(def ^:private max-http-bytes (* 8 1024 1024))
(def ^:private io-timeout-ms 30000)
(def ^:private max-roster-peers 4096)
(def ^:private mbx-meta-timeout-ms 30000)
(def ^:private mbx-poll-timeout-ms 60000)
(def ^:private mbx-default-page-limit 50)
(def ^:private mbx-slow-page-limit 5)
(def ^:private mbx-max-pages-per-bucket 64)

(defn- mbx-deposit-timeout-ms [n-bytes]
  (+ (max 30000 (* 1000 (js/Math.ceil (/ (max 0 n-bytes) 1024)))) 15000))

(defn- timeout-error? [err-str]
  (boolean (and err-str (re-find #"(?i)timed?\s*out|timeout|aborted" (str err-str)))))

(defn- valid-peer-id? [s]
  (and (string? s) (boolean (re-matches #"[0-9a-f]{32}" s))))

(defn- onion-url? [raw]
  (try
    (let [h (-> (js/URL. (str raw)) (.-hostname) (str/replace #"\.$" "") str/lower-case)]
      (str/ends-with? h ".onion"))
    (catch :default _
      (str/includes? (str/lower-case (str raw)) ".onion"))))

(defn- assert-no-ctl! [s label]
  (when (re-find #"[\x00-\x1f\x7f]" (str s))
    (throw (ex-info (str label " contains forbidden control character") {:error :bad-header}))))

(defn- strip-brackets [h]
  (let [s (str h)]
    (if (and (str/starts-with? s "[") (str/ends-with? s "]"))
      (subs s 1 (dec (count s)))
      s)))

(defn- parse-port [port-str default-port label]
  (let [p (if (str/blank? port-str) default-port (js/parseInt port-str 10))]
    (when (or (js/isNaN p) (< p 1) (> p 65535))
      (throw (ex-info (str "invalid " label " port: " port-str) {:error :bad-port})))
    p))

(defn parse-url [raw]
  (let [u (js/URL. raw)
        proto (.-protocol u)
        tls? (or (= proto "https:") (= proto "wss:"))]
    {:protocol proto
     :hostname (strip-brackets (.-hostname u))
     :host (.-host u)
     :port (parse-port (.-port u) (if tls? 443 80) "url")
     :path (str (.-pathname u) (.-search u))
     :tls? tls?}))

;; ---------------------------------------------------------------------------
;; Buffered socket reader (no sock.unshift race)
;; ---------------------------------------------------------------------------

(defn- make-socket-reader [^js sock]
  (let [buf (atom (js/Buffer.alloc 0))
        waiters (atom [])
        ended? (atom false)
        err (atom nil)
        flush! (fn []
                 (loop []
                   (when-let [{:keys [len resolve reject]} (first @waiters)]
                     (cond
                       (>= (.-length @buf) len)
                       (let [out (.subarray @buf 0 len)]
                         (reset! buf (.subarray @buf len))
                         (swap! waiters subvec 1)
                         (resolve out)
                         (recur))
                       @err (do (swap! waiters subvec 1) (reject @err) (recur))
                       @ended? (do (swap! waiters subvec 1) (reject (ex-info "unexpected EOF" {})) (recur))))))
        on-data (fn [chunk] (swap! buf #(js/Buffer.concat #js [% chunk])) (flush!))
        on-err (fn [e] (reset! err e) (flush!))
        on-end (fn [] (reset! ended? true) (flush!))]
    (.on sock "data" on-data)
    (.on sock "error" on-err)
    (.on sock "end" on-end)
    {:read-exact (fn [len]
                   (js/Promise. (fn [resolve reject]
                                  (swap! waiters conj {:len len :resolve resolve :reject reject})
                                  (flush!))))
     :read-until (fn [needle max-len]
                   (js/Promise. (fn [resolve reject]
                                  (let [try-match (fn []
                                                    (let [idx (.indexOf @buf needle)]
                                                      (cond
                                                        (>= idx 0)
                                                        (let [out (.subarray @buf 0 (+ idx (count needle)))]
                                                          (reset! buf (.subarray @buf (+ idx (count needle))))
                                                          (resolve out)
                                                          true)
                                                        (> (.-length @buf) max-len)
                                                        (do (reject (ex-info "proxy header too large" {})) true)
                                                        @err (do (reject @err) true)
                                                        @ended? (do (reject (ex-info "unexpected EOF" {})) true)
                                                        :else false)))]
                                    (when-not (try-match)
                                      (let [poll (atom nil)]
                                        (reset! poll (fn []
                                                       (when (try-match)
                                                         (.off sock "data" @poll)
                                                         (.off sock "error" @poll)
                                                         (.off sock "end" @poll))))
                                        (.on sock "data" @poll)
                                        (.on sock "error" @poll)
                                        (.on sock "end" @poll)))))))
     :release! (fn []
                 (.off sock "data" on-data)
                 (.off sock "error" on-err)
                 (.off sock "end" on-end)
                 (let [rest @buf]
                   (reset! buf (js/Buffer.alloc 0))
                   rest))}))

(defn- safe-decode [s]
  (try (js/decodeURIComponent s) (catch :default _ s)))

(defn- format-host-port [^js net-mod host port]
  (let [bare (strip-brackets host)]
    (if (= 6 (.isIP net-mod bare))
      (str "[" bare "]:" port)
      (str bare ":" port))))

(defn- encode-socks5-addr [^js net-mod host]
  (let [bare (strip-brackets host)
        ver (.isIP net-mod bare)]
    (cond
      (= ver 4)
      (let [octs (map #(js/parseInt % 10) (str/split bare #"\."))]
        (js/Buffer.from (clj->js (cons 0x01 octs))))
      (= ver 6)
      (let [[head tail] (str/split bare #"::" 2)
            hp (if (str/blank? head) [] (vec (remove str/blank? (str/split head #":"))))
            tp (if (str/blank? tail) [] (vec (remove str/blank? (str/split tail #":"))))
            missing (- 8 (count hp) (count tp))
            words (vec (concat hp (repeat (max 0 missing) "0") tp))
            buf (js/Buffer.alloc 17)]
        (aset buf 0 0x04)
        (dotimes [i 8]
          (.writeUInt16BE buf (js/parseInt (or (nth words i nil) "0") 16) (+ 1 (* i 2))))
        buf)
      :else
      (let [hb (js/Buffer.from bare "utf8")]
        (when (or (zero? (.-length hb)) (> (.-length hb) 255))
          (throw (ex-info "SOCKS5 host length must be 1..255" {:error :bad-host})))
        (js/Buffer.concat #js [(js/Buffer.from #js [0x03 (.-length hb)]) hb])))))

(defn- parse-proxy [proxy-url]
  (let [u (js/URL. proxy-url)
        proto (.-protocol u)
        host (strip-brackets (.-hostname u))
        user (when-not (str/blank? (.-username u)) (safe-decode (.-username u)))
        pass (when (some? user) (safe-decode (.-password u)))]
    (when (str/blank? host)
      (throw (ex-info "proxy missing host" {:error :bad-proxy})))
    (assert-no-ctl! host "proxy host")
    (when user (assert-no-ctl! user "proxy username"))
    (when pass (assert-no-ctl! pass "proxy password"))
    (cond
      (or (= proto "socks5:") (= proto "socks5h:"))
      {:scheme :socks5 :host host :port (parse-port (.-port u) 1080 "proxy") :username user :password pass}
      (= proto "http:")
      {:scheme :http :host host :port (parse-port (.-port u) 8080 "proxy") :username user :password pass}
      :else (throw (ex-info (str "unsupported proxy scheme: " proto) {:error :bad-proxy})))))

(defn- with-timeout [p ms label]
  (js/Promise.
   (fn [resolve reject]
     (let [t (js/setTimeout #(reject (ex-info (str label " timed out") {:error :timeout})) ms)]
       (when (.-unref t) (.unref t))
       (-> p
           (.then (fn [v] (js/clearTimeout t) (resolve v)))
           (.catch (fn [e] (js/clearTimeout t) (reject e))))))))

(defn- socks5-handshake [net-mod ^js sock target-host target-port auth]
  (let [reader (make-socket-reader sock)
        addr-buf (encode-socks5-addr net-mod target-host)
        has-auth? (some? (:username auth))]
    (.write sock (if has-auth?
                   (js/Buffer.from #js [0x05 0x02 0x00 0x02])
                   (js/Buffer.from #js [0x05 0x01 0x00])))
    (-> ((:read-exact reader) 2)
        (.then (fn [^js g]
                 (when-not (= (aget g 0) 0x05)
                   (throw (ex-info "SOCKS5 invalid greeting version" {})))
                 (case (aget g 1)
                   0x00 (js/Promise.resolve nil)
                   0x02 (do
                          (when-not has-auth? (throw (ex-info "SOCKS5 requires auth" {})))
                          (let [ub (js/Buffer.from (or (:username auth) "") "utf8")
                                pb (js/Buffer.from (or (:password auth) "") "utf8")]
                            (when (or (> (.-length ub) 255) (> (.-length pb) 255))
                              (throw (ex-info "SOCKS5 credentials exceed 255 bytes" {})))
                            (.write sock (js/Buffer.concat #js [(js/Buffer.from #js [0x01 (.-length ub)]) ub
                                                                (js/Buffer.from #js [(.-length pb)]) pb]))
                            (-> ((:read-exact reader) 2)
                                (.then (fn [^js ar]
                                         (when (or (not= (aget ar 0) 0x01) (not= (aget ar 1) 0x00))
                                           (throw (ex-info "SOCKS5 auth failed" {}))))))))
                   (throw (ex-info (str "SOCKS5 rejected auth method " (aget g 1)) {})))))
        (.then (fn [_]
                 (let [pbuf (js/Buffer.alloc 2)]
                   (.writeUInt16BE pbuf target-port 0)
                   (.write sock (js/Buffer.concat #js [(js/Buffer.from #js [0x05 0x01 0x00]) addr-buf pbuf]))
                   ((:read-exact reader) 4))))
        (.then (fn [^js hdr]
                 (when (or (not= (aget hdr 0) 0x05) (not= (aget hdr 1) 0x00))
                   (throw (ex-info (str "SOCKS5 connect failed: " (aget hdr 1)) {})))
                 (case (aget hdr 3)
                   0x01 ((:read-exact reader) 6)
                   0x04 ((:read-exact reader) 18)
                   0x03 (.then ((:read-exact reader) 1)
                               (fn [^js l] ((:read-exact reader) (+ (aget l 0) 2))))
                   (throw (ex-info "SOCKS5 unknown ATYP" {})))))
        (.then (fn [_] ((:release! reader))))
        (.catch (fn [e] ((:release! reader)) (throw e))))))

(defn- http-connect-handshake [net-mod ^js sock target-host target-port auth]
  (let [reader (make-socket-reader sock)
        _ (assert-no-ctl! target-host "CONNECT host")
        hp (format-host-port net-mod target-host target-port)
        auth-hdr (if (some? (:username auth))
                   (str "Proxy-Authorization: Basic "
                        (.toString (js/Buffer.from (str (:username auth) ":" (or (:password auth) "")) "utf8") "base64")
                        "\r\n")
                   "")]
    (.write sock (str "CONNECT " hp " HTTP/1.1\r\nHost: " hp "\r\n" auth-hdr "\r\n"))
    (-> ((:read-until reader) "\r\n\r\n" 16384)
        (.then (fn [^js head-buf]
                 (let [line (first (str/split (.toString head-buf "utf8") #"\r\n"))
                       code (js/parseInt (second (str/split line #"\s+")) 10)]
                   (when-not (and (<= 200 code) (< code 300))
                     (throw (ex-info (str "HTTP CONNECT rejected: " line) {})))
                   ((:release! reader)))))
        (.catch (fn [e] ((:release! reader)) (throw e))))))

(defn- open-proxied-socket [target-host target-port tls? proxy-url]
  (let [net (js/require "node:net")
        tls (js/require "node:tls")
        bare-target (strip-brackets target-host)
        sock-ref (atom nil)]
    (assert-no-ctl! bare-target "target host")
    (-> (with-timeout
          (js/Promise.
           (fn [resolve reject]
             (let [p (when proxy-url (parse-proxy proxy-url))
                   ^js sock (if p
                              (.connect net #js {:host (:host p) :port (:port p)})
                              (.connect net #js {:host bare-target :port target-port}))]
               (reset! sock-ref sock)
               (.once sock "error" reject)
               (.once sock "connect"
                      (fn []
                        (-> (if p
                              (if (= (:scheme p) :socks5)
                                (socks5-handshake net sock bare-target target-port p)
                                (http-connect-handshake net sock bare-target target-port p))
                              (js/Promise.resolve (js/Buffer.alloc 0)))
                            (.then (fn [^js extra]
                                     (when (and extra (pos? (.-length extra)))
                                       (.unshift sock extra))
                                     (if tls?
                                       (let [^js ts (.connect tls #js {:socket sock :servername bare-target})]
                                         (reset! sock-ref ts)
                                         (.once ts "error" reject)
                                         (.once ts "secureConnect" #(resolve ts)))
                                       (resolve sock))))
                            (.catch (fn [e] (.destroy sock) (reject e)))))))))
          io-timeout-ms
          "socket connect/handshake")
        (.catch (fn [e]
                  (when-let [^js s @sock-ref]
                    (try (.destroy s) (catch :default _ nil)))
                  (throw e))))))

(defn decode-chunked
  ([^js buf] (decode-chunked buf max-http-bytes))
  ([^js buf max-bytes]
   (loop [off 0 total 0 parts []]
     (if (>= off (.-length buf))
       (js/Buffer.concat (into-array parts))
       (let [crlf (.indexOf buf "\r\n" off)]
         (when (< crlf 0)
           (throw (ex-info "truncated chunk header" {:error :bad-chunk})))
         (let [len-str (str/trim (first (str/split (.toString (.subarray buf off crlf) "utf8") #";")))]
           (when-not (re-matches #"[0-9a-fA-F]+" len-str)
             (throw (ex-info "invalid chunk size" {:error :bad-chunk})))
           (let [len (js/parseInt len-str 16)]
             (when (or (not (js/Number.isSafeInteger len)) (neg? len))
               (throw (ex-info "invalid chunk size" {:error :bad-chunk})))
             (if (zero? len)
               (js/Buffer.concat (into-array parts))
               (let [start (+ crlf 2)
                     end (+ start len)
                     next-total (+ total len)]
                 (when (> (+ end 2) (.-length buf))
                   (throw (ex-info "truncated chunk body" {:error :bad-chunk})))
                 (when (or (not= (aget buf end) 0x0d) (not= (aget buf (inc end)) 0x0a))
                   (throw (ex-info "missing chunk CRLF" {:error :bad-chunk})))
                 (when (> next-total max-bytes)
                   (throw (ex-info "chunked response exceeded limit" {:error :too-large})))
                 (recur (+ end 2) next-total (conj parts (.subarray buf start end))))))))))))

(defn http-request!
  "Returns a core.async channel yielding {:status n :body [bytes]} or {:error msg}."
  ([method url headers body proxy-url]
   (http-request! method url headers body proxy-url max-http-bytes io-timeout-ms))
  ([method url headers body proxy-url max-bytes]
   (http-request! method url headers body proxy-url max-bytes io-timeout-ms))
  ([method url headers body proxy-url max-bytes timeout-ms]
   (let [ch (chan 1)
         eff-timeout-ms (if (and (number? timeout-ms) (pos? timeout-ms)) timeout-ms io-timeout-ms)
        has-host? (or (contains? headers "Host") (contains? headers "host"))
        has-origin? (or (contains? headers "Origin") (contains? headers "origin"))]
    (try
      (assert-no-ctl! method "HTTP method")
      (doseq [[k v] headers]
        (assert-no-ctl! k "HTTP header name")
        (assert-no-ctl! v "HTTP header value"))
      (when (and (not (node?)) (or proxy-url has-host? has-origin?))
        (throw (ex-info "proxy, host-header, and origin-header require Node.js runtime" {:error :unsupported})))
      (let [u (parse-url url)]
        (when-not (or (= (:protocol u) "https:") (= (:protocol u) "http:"))
          (throw (ex-info (str "unsupported HTTP scheme: " (:protocol u)) {:error :bad-scheme})))
        (assert-no-ctl! (:path u) "HTTP path")
        (if (and (node?) (or proxy-url has-host? has-origin?))
          (let [net (js/require "node:net")]
            (-> (open-proxied-socket (:hostname u) (:port u) (:tls? u) proxy-url)
                (.then (fn [^js sock]
                         (let [default-host (if (or (and (:tls? u) (= (:port u) 443))
                                                    (and (not (:tls? u)) (= (:port u) 80)))
                                              (if (= 6 (.isIP net (:hostname u))) (str "[" (:hostname u) "]") (:hostname u))
                                              (format-host-port net (:hostname u) (:port u)))
                               hdrs (cond-> (merge {"Connection" "close" "Accept-Encoding" "identity"} headers)
                                      (not has-host?) (assoc "Host" default-host)
                                      body (assoc "Content-Length" (str (count body))))
                               head (str method " " (:path u) " HTTP/1.1\r\n"
                                         (apply str (map (fn [[k v]] (str k ": " v "\r\n")) hdrs))
                                         "\r\n")
                               chunks (atom [])
                               total (atom 0)
                               done? (atom false)
                               timer (js/setTimeout #(when (compare-and-set! done? false true)
                                                       (.destroy sock)
                                                       (put! ch {:error "HTTP request timed out"})
                                                       (close! ch))
                                                    eff-timeout-ms)]
                           (when (.-unref timer) (.unref timer))
                           (.on sock "data" (fn [^js c]
                                              (when-not @done?
                                                (let [n (+ @total (.-length c))]
                                                  (if (> n (+ max-bytes 16384))
                                                    (when (compare-and-set! done? false true)
                                                      (js/clearTimeout timer)
                                                      (.destroy sock)
                                                      (put! ch {:error "HTTP response exceeded size limit"})
                                                      (close! ch))
                                                    (do (reset! total n) (swap! chunks conj c)))))))
                           (.once sock "error" (fn [e]
                                                 (when (compare-and-set! done? false true)
                                                   (js/clearTimeout timer)
                                                   (put! ch {:error (.-message e)})
                                                   (close! ch))))
                           (.once sock "end"
                                  (fn []
                                    (when (compare-and-set! done? false true)
                                      (js/clearTimeout timer)
                                      (try
                                        (let [raw (js/Buffer.concat (into-array @chunks))
                                              sep (.indexOf raw "\r\n\r\n")]
                                          (if (< sep 0)
                                            (put! ch {:error "malformed HTTP response"})
                                            (let [head-txt (.toString (.subarray raw 0 sep) "utf8")
                                                  status-line (first (str/split head-txt #"\r\n"))
                                                  status (js/parseInt (second (str/split status-line #"\s+")) 10)
                                                  raw-body (.subarray raw (+ sep 4))
                                                  final-body (if (re-find #"(?i)transfer-encoding:\s*chunked" head-txt)
                                                               (decode-chunked raw-body max-bytes)
                                                               raw-body)]
                                              (put! ch {:status status :body (w/u8->vec final-body)}))))
                                        (catch :default e
                                          (put! ch {:error (ex-message e)})))
                                      (close! ch))))
                           (.write sock head)
                           (when body (.write sock (js/Buffer.from (w/vec->u8 body))))
                           (.resume sock))))
                (.catch (fn [e] (put! ch {:error (or (.-message e) (str e))}) (close! ch)))))
          (let [fetch-hdrs (cond-> (merge {} headers)
                               (not (or (contains? headers "Accept-Encoding")
                                        (contains? headers "accept-encoding")))
                               (assoc "Accept-Encoding" "identity"))]
            (-> (js/fetch url (clj->js (cond-> {:method method
                                                :headers fetch-hdrs
                                                :redirect "error"
                                                :signal (when (exists? js/AbortSignal)
                                                          (.timeout js/AbortSignal eff-timeout-ms))}
                                         body (assoc :body (w/vec->u8 body)))))
                (.then (fn [^js resp]
                         (let [cl (some-> (.get (.-headers resp) "content-length") str/trim)]
                           (cond
                             (and cl (re-matches #"[0-9]+" cl) (> (js/Number cl) max-bytes))
                             (do
                               (when (and (.-body resp) (.-cancel (.-body resp)))
                                 (try (.cancel (.-body resp)) (catch :default _ nil)))
                               (put! ch {:error "HTTP response exceeded size limit"})
                               (close! ch))
                             (nil? (.-body resp))
                             (do
                               (put! ch {:status (.-status resp) :body []})
                               (close! ch))
                             :else
                             (let [^js reader (.getReader (.-body resp))
                                   parts (atom [])
                                   total (atom 0)
                                   pump (fn pump []
                                          (-> (.read reader)
                                              (.then (fn [^js chunk]
                                                       (if (.-done chunk)
                                                         (let [out (js/Uint8Array. @total)]
                                                           (loop [ps @parts off 0]
                                                             (when-let [^js p (first ps)]
                                                               (.set out p off)
                                                               (recur (next ps) (+ off (.-byteLength p)))))
                                                           (try (.releaseLock reader) (catch :default _ nil))
                                                           (put! ch {:status (.-status resp) :body (w/u8->vec out)})
                                                           (close! ch))
                                                         (let [^js val (.-value chunk)
                                                               n (if val (.-byteLength val) 0)
                                                               next-total (+ @total n)]
                                                           (if (> next-total max-bytes)
                                                             (do
                                                               (try (.cancel reader) (catch :default _ nil))
                                                               (try (.releaseLock reader) (catch :default _ nil))
                                                               (put! ch {:error "HTTP response exceeded size limit"})
                                                               (close! ch))
                                                             (do
                                                               (when (pos? n)
                                                                 (swap! parts conj val)
                                                                 (reset! total next-total))
                                                               (pump)))))))
                                              (.catch (fn [e]
                                                        (try (.releaseLock reader) (catch :default _ nil))
                                                        (put! ch {:error (or (.-message e) (str e))})
                                                        (close! ch)))))]
                               (pump))))))
                (.catch (fn [e] (put! ch {:error (or (.-message e) (str e))}) (close! ch)))))))
      (catch :default e
        (put! ch {:error (ex-message e)})
        (close! ch)))
    ch)))

;; ---------------------------------------------------------------------------
;; DOM #fragment helper
;; ---------------------------------------------------------------------------

(defn consume-invite-from-location!
  [{loc-opt :location hist-opt :history param :param}]
  (let [loc (or loc-opt (when (exists? js/location) js/location))
        hist (or hist-opt (when (exists? js/history) js/history))]
    (when loc
      (let [hash (if (map? loc) (:hash loc) (.-hash loc))
            href (if (map? loc) (:href loc) (.-href loc))]
        (when-not (str/blank? hash)
          (try
            (w/parse-invite-fragment hash param)
            (finally
              (when (some? hist)
                (try
                  (let [clean (w/scrub-url href)]
                    (cond
                      (map? hist) (when-let [f (:replace-state! hist)] (f clean))
                      :else (.replaceState hist nil "" clean)))
                  (catch :default _ nil))))))))))

(defn consume-multi-invite-from-location!
  [{loc-opt :location hist-opt :history param :param}]
  (let [loc (or loc-opt (when (exists? js/location) js/location))
        hist (or hist-opt (when (exists? js/history) js/history))]
    (when loc
      (let [hash (if (map? loc) (:hash loc) (.-hash loc))
            href (if (map? loc) (:href loc) (.-href loc))]
        (when-not (str/blank? hash)
          (try
            (w/parse-multi-invite-fragment hash param)
            (finally
              (when (some? hist)
                (try
                  (let [clean (w/scrub-url href)]
                    (cond
                      (map? hist) (when-let [f (:replace-state! hist)] (f clean))
                      :else (.replaceState hist nil "" clean)))
                  (catch :default _ nil))))))))))

;; ---------------------------------------------------------------------------
;; Mailbox client
;; ---------------------------------------------------------------------------

(defn- pct-encode [s] (js/encodeURIComponent s))

(deftype MailboxHandle [state]
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer "#<ap2p/mailbox <redacted>>"))
  Object
  (toString [_] "#<ap2p/mailbox <redacted>>")
  (toJSON [_] "<redacted>"))

(defn- mbx-state [m]
  (if (instance? MailboxHandle m) (.-state ^MailboxHandle m) m))

(deftype MailboxToken [token expires-at-ms room]
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer "#<ap2p/mailbox-token <redacted>>"))
  Object
  (toString [_] "#<ap2p/mailbox-token <redacted>>")
  (toJSON [_] "<redacted>"))

(defn- has-ctl? [s]
  (boolean (re-find #"[\x00-\x1f\x7f]" (str s))))

(defn- provider-cache-key [provider base-url room]
  (let [norm (str/replace (str base-url) #"/+$" "")]
    (if (and (:scope-to-room? provider) (not (str/blank? room)))
      (str norm "|" room)
      (str norm "|*"))))

(deftype RedactedProvider [cfg label]
  ILookup
  (-lookup [_ k] (get cfg k))
  (-lookup [_ k not-found] (get cfg k not-found))
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer (str "#<" label " <redacted>>")))
  Object
  (toString [_] (str "#<" label " <redacted>>"))
  (toJSON [_] "<redacted>"))

(defn open-mint-token-provider [{:keys [origin-header host-header proxy ttl-seconds scope-to-room? renew-before-seconds now-ms]}]
  (RedactedProvider.
    {:kind :open-mint
     :origin-header origin-header
     :host-header host-header
     :proxy proxy
     :ttl-seconds ttl-seconds
     :scope-to-room? (boolean scope-to-room?)
     :renew-before-ms (* 1000 (max 0 (or renew-before-seconds 300)))
     :now-ms (or now-ms #(js/Date.now))
     :cache (atom {})
     :inflight (atom {})}
    "ap2p/mailbox-token-provider"))

(defn custom-token-provider [{:keys [fetcher scope-to-room? renew-before-seconds now-ms]}]
  (RedactedProvider.
    {:kind :custom
     :fetcher fetcher
     :scope-to-room? (boolean scope-to-room?)
     :renew-before-ms (* 1000 (max 0 (or renew-before-seconds 30)))
     :now-ms (or now-ms #(js/Date.now))
     :cache (atom {})
     :inflight (atom {})}
    "ap2p/mailbox-token-provider"))

(defn- mailbox-token-str [^MailboxToken t] (.-token t))

(defn mbx-provider-invalidate! [provider base-url room failed-token]
  (let [k (provider-cache-key provider base-url room)]
    (swap! (:cache provider)
           (fn [m]
             (let [^MailboxToken cur (get m k)]
               (if (and (some? failed-token) cur (not= (.-token cur) failed-token))
                 m
                 (dissoc m k)))))
    nil))

(defn mbx-provider-token! [provider base-url room]
  (let [out (chan 1)
        norm (str/replace (str base-url) #"/+$" "")
        k (provider-cache-key provider norm room)
        now ((:now-ms provider))
        ^MailboxToken cached (get @(:cache provider) k)]
    (cond
      (and (= :open-mint (:kind provider)) (onion-url? norm) (nil? (:proxy provider)))
      (do (put! out {:error ".onion mailbox-credentials endpoint requires :proxy"})
          (close! out)
          out)

      (and cached (> (- (.-expires_at_ms cached) now) (:renew-before-ms provider)))
      (do (put! out {:token (.-token cached) :mailbox-token cached})
          (close! out)
          out)

      (contains? @(:inflight provider) k)
      (do (swap! (:inflight provider) update k conj out)
          out)

      :else
      (do
        (swap! (:inflight provider) assoc k [out])
        (a/go
          (let [result
                (try
                  (if (= :custom (:kind provider))
                    (let [req-room (when (:scope-to-room? provider) room)
                          r (a/<! ((:fetcher provider) norm req-room))]
                      (if (:error r)
                        r
                        (let [^MailboxToken tok (if (instance? MailboxToken r)
                                                  r
                                                  (MailboxToken. (:token r) (or (:expires-at-ms r) (+ ((:now-ms provider)) 3600000)) (:room r)))]
                          (swap! (:cache provider) assoc k tok)
                          {:token (mailbox-token-str tok) :mailbox-token tok})))
                    (let [query (cond-> []
                                  (and (:scope-to-room? provider) (not (str/blank? room)))
                                  (conj (str "room=" (pct-encode room)))
                                  (some? (:ttl-seconds provider))
                                  (conj (str "ttl=" (:ttl-seconds provider))))
                          url (str norm "/mailbox-credentials" (when (seq query) (str "?" (str/join "&" query))))
                          hdrs (cond-> {}
                                 (:host-header provider) (assoc "Host" (:host-header provider))
                                 (:origin-header provider) (assoc "Origin" (:origin-header provider)))
                          r (a/<! (http-request! "GET" url hdrs nil (:proxy provider) 65536 mbx-meta-timeout-ms))]
                      (cond
                        (:error r) r
                        (not (and (<= 200 (:status r)) (< (:status r) 300)))
                        {:error (str "mailbox-credentials status " (:status r))}
                        :else
                        (let [parsed (w/parse-json-raw (w/vec->utf8 (:body r)))
                              tok (get parsed "token")]
                          (if (or (not (string? tok)) (str/blank? tok) (has-ctl? tok))
                            {:error "mailbox-credentials missing or invalid token"}
                            (let [exp-raw (get parsed "expires_at")
                                  exp-ms (if (and (number? exp-raw) (js/Number.isFinite exp-raw))
                                           (* exp-raw 1000)
                                           (let [rt (or (get parsed "ttl") (get parsed "ttl_s") 3600)
                                                 ttl (if (and (number? rt) (pos? rt)) (min rt 86400) 3600)]
                                             (+ ((:now-ms provider)) (* ttl 1000))))
                                  mt (MailboxToken. tok exp-ms (get parsed "room"))]
                              (swap! (:cache provider) assoc k mt)
                              {:token tok :mailbox-token mt}))))))
                  (catch :default e
                    {:error (ex-message e)}))
                waiters (get @(:inflight provider) k [])]
            (swap! (:inflight provider) dissoc k)
            (doseq [wch waiters]
              (put! wch result)
              (close! wch))))
        out))))

(defn- normalize-dec-seq [s label]
  (let [d (str/trim (str s))]
    (when-not (re-matches #"[0-9]+" d)
      (throw (ex-info (str label " must be an unsigned decimal integer string") {:error :invalid-seq})))
    (let [t (str/replace d #"^0+" "")]
      (if (empty? t) "0" t))))

(defn- value->envelope [ep-idx bucket seq-str value]
  (let [kind (if (map? value) (get value "kind" "msg") "msg")
        id (when (map? value) (get value "id"))
        ts (when (map? value) (or (get value "ts") (get value "timestamp_ms")))
        bin (when (and (= kind "bin") (map? value) (string? (get value "d")))
              (try (w/b64->vec (get value "d")) (catch :default _ nil)))]
    {:endpoint-index ep-idx
     :bucket bucket
     :seq seq-str
     :id id
     :timestamp-ms ts
     :kind kind
     :payload value
     :binary-data bin}))

(defn make-mailbox [{:keys [base-url endpoints config secret rotation host-header origin-header token token-provider cursors-json proxy revocations poll-timeout-ms]}]
  (let [multi? (> (count endpoints) 1)
        raw-eps (if (seq endpoints)
                  (mapv (fn [ep]
                          {:base-url (str/replace (str (or (:base-url ep) "")) #"/+$" "")
                           :host-header (if multi? (:host-header ep) (or (:host-header ep) host-header))
                           :origin-header (or (:origin-header ep) origin-header)
                           :proxy (or (:proxy ep) proxy)
                           :token-provider (or (:token-provider ep) token-provider)
                           :token (if multi? (:token ep) (or (:token ep) token))})
                        endpoints)
                  (when base-url
                    [{:base-url (str/replace (str base-url) #"/+$" "")
                      :host-header host-header
                      :origin-header origin-header
                      :proxy proxy
                      :token-provider token-provider
                      :token token}]))]
    (when (empty? raw-eps)
      (throw (ex-info "at least one mailbox endpoint is required" {:error :invalid-config})))
    (let [any-proxy? (boolean (some :proxy raw-eps))]
      (doseq [ep raw-eps]
        (when (str/blank? (:base-url ep))
          (throw (ex-info "mailbox endpoint :base-url must not be empty" {:error :invalid-config})))
        (when (and (onion-url? (:base-url ep)) (nil? (:proxy ep)))
          (throw (ex-info ".onion mailbox endpoint requires :proxy" {:error :invalid-config})))
        (when (and any-proxy? (nil? (:proxy ep)))
          (throw (ex-info "cannot mix proxied and direct mailbox endpoints" {:error :invalid-config})))
        (when-let [prov (:token-provider ep)]
          (when (and (= :open-mint (:kind prov)) (not= (:proxy prov) (:proxy ep)))
            (throw (ex-info "token provider proxy configuration must match mailbox endpoint proxy" {:error :invalid-config}))))
        (when (and (not (node?)) (or (:proxy ep) (:host-header ep) (:origin-header ep)))
          (throw (ex-info "proxy, host-header, and origin-header require Node.js runtime" {:error :unsupported})))))
    (let [eng (w/make-mailbox-engine config secret (or rotation {:mode :daily-utc :lookback-days 7}))]
      (when cursors-json
        (w/mbx-import-cursors-json! eng cursors-json))
      (MailboxHandle.
       {:config config
        :revocations revocations
        :poll-timeout-ms (if (and (number? poll-timeout-ms) (pos? poll-timeout-ms))
                           (max 50 poll-timeout-ms)
                           mbx-poll-timeout-ms)
        :endpoints (vec (map-indexed
                         (fn [idx ep]
                           (let [tok (:token ep)]
                             (assoc ep
                                    :index idx
                                    :id (str idx ":" (:base-url ep))
                                    :token (atom tok)
                                    :page-limit (atom mbx-default-page-limit)
                                    :token-expires-ms (atom (if (and (string? tok) (not (str/blank? tok))) js/Infinity 0)))))
                         raw-eps))
        :engine eng}))))

(defn mbx-export-cursors-json [mbx-h]
  (w/mbx-export-cursors-json (:engine (mbx-state mbx-h))))

(defn mbx-import-cursors-json! [mbx-h cursors-json]
  (w/mbx-import-cursors-json! (:engine (mbx-state mbx-h)) cursors-json))

(defn mbx-set-cursor! [mbx-h bucket seq-dec endpoint-index]
  (let [mbx (mbx-state mbx-h)
        ep (nth (:endpoints mbx) (or endpoint-index 0) nil)]
    (when-not ep (throw (ex-info (str "invalid endpoint index: " endpoint-index) {:error :invalid-endpoint})))
    (w/mbx-set-cursor-for! (:engine mbx) (:id ep) bucket seq-dec)))

(defn mbx-active-buckets [mbx-h now-unix-s endpoint-index]
  (let [mbx (mbx-state mbx-h)
        ep (nth (:endpoints mbx) (or endpoint-index 0) nil)]
    (when-not ep (throw (ex-info (str "invalid endpoint index: " endpoint-index) {:error :invalid-endpoint})))
    (mapv :bucket (w/mbx-poll-targets-for (:engine mbx) (:id ep) (or now-unix-s (js/Math.floor (/ (js/Date.now) 1000)))))))

(defn- mbx-ensure-token
  ([ep] (mbx-ensure-token ep nil))
  ([ep room]
   (if-let [prov (:token-provider ep)]
     (mbx-provider-token! prov (:base-url ep) room)
     (let [out (chan 1)
           now-ms (js/Date.now)]
       (if-let [t (let [cur @(:token ep)]
                    (when (and (string? cur)
                               (not (str/blank? cur))
                               (< (+ now-ms 30000) @(:token-expires-ms ep)))
                      cur))]
         (do (put! out {:token t}) (close! out))
         (let [url (str (:base-url ep) "/mailbox-credentials")
               hdrs (cond-> {}
                      (:host-header ep) (assoc "Host" (:host-header ep))
                      (:origin-header ep) (assoc "Origin" (:origin-header ep)))]
           (a/go
             (try
               (let [r (a/<! (http-request! "GET" url hdrs nil (:proxy ep) 65536 mbx-meta-timeout-ms))]
                 (cond
                   (:error r) (put! out r)
                   (not= 200 (:status r)) (put! out {:error (str "mailbox-credentials status " (:status r))})
                   :else
                   (let [parsed (w/parse-json-raw (w/vec->utf8 (:body r)))
                         tok (get parsed "token")
                         raw-ttl (or (get parsed "ttl") (get parsed "ttl_s"))
                         ttl (if (and (number? raw-ttl) (pos? raw-ttl)) raw-ttl 3600)]
                     (if (or (not (string? tok)) (str/blank? tok))
                       (put! out {:error "mailbox-credentials missing or empty token"})
                       (do
                         (reset! (:token ep) tok)
                         (reset! (:token-expires-ms ep) (+ (js/Date.now) (* ttl 1000)))
                         (put! out {:token tok}))))))
               (catch :default e
                 (put! out {:error (ex-message e)})))
             (close! out))))
       out))))

(defn- mbx-invalidate-token! [ep room failed-tok]
  (if-let [prov (:token-provider ep)]
    (mbx-provider-invalidate! prov (:base-url ep) room failed-tok)
    (when (and (= @(:token ep) failed-tok) (not= @(:token-expires-ms ep) js/Infinity))
      (reset! (:token ep) nil)
      (reset! (:token-expires-ms ep) 0))))

(defn- mbx-deposit-inner [mbx-h inner-json]
  (let [mbx (mbx-state mbx-h)
        out (chan 1)
        now-s (js/Math.floor (/ (js/Date.now) 1000))]
    (a/go
      (try
        (let [dep (w/mbx-build-deposit (:engine mbx) now-s inner-json)
              chs (mapv (fn [ep]
                          (a/go
                            (loop [attempt 0]
                              (let [tr (a/<! (mbx-ensure-token ep (:mailbox-room-id dep)))]
                                (if (:error tr)
                                  {:error (:error tr)}
                                  (let [hdrs (cond-> {"Authorization" (str "Bearer " (:token tr))}
                                               (:host-header ep) (assoc "Host" (:host-header ep))
                                               (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                        url (str (:base-url ep) "/mailbox/v1/rooms/" (pct-encode (:mailbox-room-id dep)) "/messages")
                                        r (a/<! (http-request! "POST" url hdrs (:blob dep) (:proxy ep) max-http-bytes (mbx-deposit-timeout-ms (count (:blob dep)))))]
                                    (cond
                                      (and (= 401 (:status r)) (zero? attempt))
                                      (do (mbx-invalidate-token! ep (:mailbox-room-id dep) (:token tr))
                                          (recur 1))
                                      (or (:error r) (not (#{200 201} (:status r))))
                                      {:error (or (:error r) (str "deposit status " (:status r)))}
                                      :else
                                      (let [parsed (try (w/parse-json-raw (w/vec->utf8 (:body r))) (catch :default _ {}))]
                                        {:seq (get parsed "seq" "0")}))))))))
                        (:endpoints mbx))
              first-seq (atom nil)
              last-err (atom nil)]
          (doseq [ch chs]
            (let [res (a/<! ch)]
              (if (:error res)
                (reset! last-err (:error res))
                (when (nil? @first-seq)
                  (reset! first-seq (:seq res))))))
          (if (some? @first-seq)
            (put! out {:bucket (:bucket dep) :seq @first-seq})
            (put! out {:error (or @last-err "all mailbox endpoints failed")})))
        (catch :default e
          (put! out {:error (ex-message e)})))
      (close! out))
    out))

(defn mbx-deposit! [mbx payload]
  (mbx-deposit-inner mbx (w/json-str {"kind" "msg" "payload" payload})))

(defn mbx-deposit-bytes! [mbx bytes]
  (mbx-deposit-inner mbx (w/json-str {"kind" "bin" "d" (w/bytes->b64 bytes)})))

(defn mbx-deposit-revocation! [mbx tombstone]
  (mbx-deposit-inner mbx (w/json-str {"kind" "revoke" "tombstone" tombstone})))

(defn- mbx-poll-messages-inner! [mbx-h allow-partial?]
  (let [mbx (mbx-state mbx-h)
        out (chan 1)
        now-s (js/Math.floor (/ (js/Date.now) 1000))
        eps (:endpoints mbx)]
    (a/go
      (let [acc-atom (atom [])
            first-err (atom nil)
            healthy (atom 0)]
        (try
          (let [jobs (mapv (fn [ep]
                             (let [targets (w/mbx-poll-targets-for (:engine mbx) (:id ep) now-s)]
                               (a/go
                                 (let [batches (atom [])
                                       ep-ok? (atom true)
                                       ep-err (atom nil)]
                                   (loop [ts targets]
                                     (when-let [t (first ts)]
                                       (let [res (a/<! (a/go
                                                         (loop [cursor (:after-seq t)
                                                                oldest nil
                                                                acc []
                                                                bucket-bytes 0
                                                                pages 0
                                                                auth-retried? false]
                                                           (let [tr (a/<! (mbx-ensure-token ep (:mailbox-room-id t)))]
                                                             (if (:error tr)
                                                               {:ok? false :err (:error tr)}
                                                               (let [tok (:token tr)
                                                                     hdrs (cond-> {"Authorization" (str "Bearer " tok)}
                                                                            (:host-header ep) (assoc "Host" (:host-header ep))
                                                                            (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                                                     lim (max mbx-slow-page-limit @(:page-limit ep))
                                                                     url (str (:base-url ep) "/mailbox/v1/rooms/" (pct-encode (:mailbox-room-id t))
                                                                              "/messages?after=" (pct-encode cursor) "&limit=" lim)
                                                                     r (a/<! (http-request! "GET" url hdrs nil (:proxy ep) max-http-bytes (:poll-timeout-ms mbx)))]
                                                                 (cond
                                                                   (and (> lim mbx-slow-page-limit)
                                                                        (or (#{408 504} (:status r))
                                                                            (timeout-error? (:error r))))
                                                                   (do (reset! (:page-limit ep) mbx-slow-page-limit)
                                                                       (recur cursor oldest acc bucket-bytes pages auth-retried?))

                                                                   (and (= 401 (:status r)) (not auth-retried?))
                                                                   (do (mbx-invalidate-token! ep (:mailbox-room-id t) tok)
                                                                       (recur cursor oldest acc bucket-bytes pages true))

                                                                   (= 404 (:status r))
                                                                   {:ok? true :oldest-seq oldest :items acc}

                                                                   (or (:error r) (not= 200 (:status r)))
                                                                   {:ok? false :err (or (:error r) (str "poll status " (:status r)))}

                                                                   :else
                                                                   (let [parsed (try (w/parse-json-raw (w/vec->utf8 (:body r))) (catch :default _ nil))]
                                                                     (if-not (map? parsed)
                                                                       {:ok? false :err "malformed mailbox poll response"}
                                                                       (let [raw-msgs (get parsed "messages")
                                                                             items (if (sequential? raw-msgs)
                                                                                     (vec (keep (fn [m]
                                                                                                  (let [sq (when (map? m) (get m "seq"))
                                                                                                        pl (when (map? m) (get m "payload"))]
                                                                                                    (when (and (string? sq) (string? pl))
                                                                                                      (try {:seq sq :payload (w/b64->vec pl)}
                                                                                                           (catch :default _ nil)))))
                                                                                                raw-msgs))
                                                                                     [])
                                                                             next-oldest (if (some? oldest) oldest (get parsed "oldest_seq"))
                                                                             next-acc (into acc items)
                                                                             next-bytes (+ bucket-bytes (reduce (fn [s {:keys [payload]}] (+ s (count payload))) 0 items))
                                                                             cur-num (if (re-matches #"[0-9]+" (str cursor)) (js/BigInt (str cursor)) (js/BigInt 0))
                                                                             [max-n max-s] (reduce (fn [[mn ms] {:keys [seq]}]
                                                                                                     (if (re-matches #"[0-9]+" seq)
                                                                                                       (let [sn (js/BigInt seq)]
                                                                                                         (if (js* "(~{} > ~{})" sn mn) [sn seq] [mn ms]))
                                                                                                       [mn ms]))
                                                                                                   [cur-num nil]
                                                                                                   items)
                                                                             has-more? (boolean (get parsed "has_more"))
                                                                             pages' (inc pages)]
                                                                         (if (and has-more? max-s (< pages' mbx-max-pages-per-bucket) (< next-bytes 16777216) (js* "(~{} > ~{})" max-n cur-num))
                                                                           (recur max-s next-oldest next-acc next-bytes pages' auth-retried?)
                                                                           {:ok? true :oldest-seq next-oldest :items next-acc})))))))))))]
                                         (if (:ok? res)
                                           (do
                                             (when (or (seq (:items res)) (some? (:oldest-seq res)))
                                               (swap! batches conj {:bucket (:bucket t)
                                                                    :oldest-seq (:oldest-seq res)
                                                                    :items (:items res)}))
                                             (recur (next ts)))
                                           (do
                                             (reset! ep-ok? false)
                                             (reset! ep-err (:err res)))))))
                                   {:ep-index (:index ep) :ep-id (:id ep) :batches @batches :ok? @ep-ok? :err @ep-err}))))
                           eps)]
            (doseq [ch jobs]
              (let [{:keys [ep-index ep-id batches ok? err]} (a/<! ch)]
                (when (and err (nil? @first-err)) (reset! first-err err))
                (when ok? (swap! healthy inc))
                (when (or allow-partial? ok?)
                  (doseq [{:keys [bucket oldest-seq items]} batches]
                    (try
                      (let [decoded (w/mbx-ingest-polled-items-for (:engine mbx) ep-id bucket oldest-seq items)]
                        (when-let [rev (:revocations mbx)]
                          (doseq [{:keys [value]} decoded]
                            (when (and (map? value) (= "revoke" (get value "kind")) (get value "tombstone"))
                              (try (w/revocation-ingest-tracked! rev (:config mbx) (get value "tombstone"))
                                   (catch :default _ nil)))))
                        (swap! acc-atom into (map (fn [{:keys [bucket seq value]}]
                                                    (value->envelope ep-index bucket seq value))
                                                  decoded)))
                      (catch :default e
                        (when (nil? @first-err) (reset! first-err (ex-message e))))))))))
          (cond
            (= (count eps) 1)
            (if-let [e @first-err]
              (put! out {:error e :partial @acc-atom})
              (put! out {:messages @acc-atom}))
            (pos? @healthy)
            (put! out {:messages @acc-atom})
            :else
            (put! out {:error (or @first-err "all mailbox endpoints failed") :partial @acc-atom}))
          (catch :default e
            (put! out {:error (ex-message e) :partial @acc-atom}))))
      (close! out))
    out))

(defn mbx-poll-messages-partial! [mbx-h]
  (mbx-poll-messages-inner! mbx-h true))

(defn mbx-poll-messages! [mbx-h]
  (mbx-poll-messages-inner! mbx-h false))

(defn mbx-poll! [mbx-h]
  (let [out (chan 1)]
    (a/go
      (let [r (a/<! (mbx-poll-messages! mbx-h))]
        (if (:error r)
          (put! out (cond-> {:error (:error r)}
                      (:partial r) (assoc :partial (mapv :payload (:partial r)))))
          (put! out {:messages (mapv :payload (:messages r))})))
      (close! out))
    out))

(defn mbx-replay! [mbx-h {:keys [bucket after before limit endpoint-index]}]
  (let [mbx (mbx-state mbx-h)
        out (chan 1)]
    (a/go
      (try
        (let [ep-idx (or endpoint-index 0)
              ep (nth (:endpoints mbx) ep-idx nil)]
          (if-not ep
            (put! out {:error (str "invalid endpoint index: " ep-idx)})
            (let [targets (w/mbx-poll-targets-for (:engine mbx) (:id ep) (js/Math.floor (/ (js/Date.now) 1000)))
                  target (if bucket
                           (first (filter #(= (:bucket %) bucket) targets))
                           (last targets))]
              (if-not target
                (put! out {:error (if bucket (str "inactive bucket: " bucket) "no active buckets")})
                (if (and (some? after) (some? before))
                  (put! out {:error "pass either after or before, not both"})
                  (let [a-norm (when (some? after) (normalize-dec-seq after "after"))
                        b-norm (when (some? before) (normalize-dec-seq before "before"))
                        lim (max 1 (min (or limit mbx-default-page-limit) 500))
                        query (cond-> [(str "limit=" lim)]
                                a-norm (conj (str "after=" (pct-encode a-norm)))
                                b-norm (conj (str "before=" (pct-encode b-norm))))
                        url (str (:base-url ep) "/mailbox/v1/rooms/" (pct-encode (:mailbox-room-id target))
                                 "/messages?" (str/join "&" query))
                        r (a/<! (a/go
                                  (loop [attempt 0]
                                    (let [tr (a/<! (mbx-ensure-token ep (:mailbox-room-id target)))]
                                      (if (:error tr)
                                        tr
                                        (let [hdrs (cond-> {"Authorization" (str "Bearer " (:token tr))}
                                                     (:host-header ep) (assoc "Host" (:host-header ep))
                                                     (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                              res (a/<! (http-request! "GET" url hdrs nil (:proxy ep) max-http-bytes (:poll-timeout-ms mbx)))]
                                          (if (and (= 401 (:status res)) (zero? attempt))
                                            (do (mbx-invalidate-token! ep (:mailbox-room-id target) (:token tr))
                                                (recur 1))
                                            res)))))))]
                    (cond
                      (:error r) (put! out r)
                      (= 404 (:status r))
                      (put! out {:items []
                                 :has-more false
                                 :gap (boolean (and a-norm (js* "(~{} > 0n)" (js/BigInt a-norm))))})
                      (not= 200 (:status r))
                      (put! out {:error (str "replay status " (:status r))})
                      :else
                    (let [parsed (w/parse-json-raw (w/vec->utf8 (:body r)))
                          oldest (get parsed "oldest_seq")
                          latest (get parsed "latest_seq")
                          gap? (boolean (and a-norm
                                             (string? oldest)
                                             (re-matches #"[0-9]+" oldest)
                                             (js* "(~{} > (~{} + 1n))" (js/BigInt oldest) (js/BigInt a-norm))))
                          items (vec (keep (fn [m]
                                             (let [sq (when (map? m) (get m "seq"))
                                                   pl (when (map? m) (get m "payload"))]
                                               (when (and (string? sq) (string? pl))
                                                 (try
                                                   (when-let [opened (w/mbx-open-blob-in-bucket (:engine mbx) (:bucket target) (w/b64->vec pl))]
                                                     (value->envelope ep-idx (:bucket target) sq opened))
                                                   (catch :default _ nil)))))
                                           (get parsed "messages" [])))]
                      (put! out {:items items
                                 :has-more (boolean (get parsed "has_more"))
                                 :oldest-seq oldest
                                 :latest-seq latest
                                 :gap gap?})))))))))
        (catch :default e
          (put! out {:error (ex-message e)})))
      (close! out))
    out))

(defn mbx-close! [mbx-h]
  (let [mbx (mbx-state mbx-h)]
    (doseq [ep (:endpoints mbx)]
      (reset! (:token ep) nil)
      (reset! (:token-expires-ms ep) 0))
    (w/close! (:engine mbx))))

;; ---------------------------------------------------------------------------
;; TURN credentials provider
;; ---------------------------------------------------------------------------

(deftype TurnServer [urls username credential]
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer (str "#<ap2p/turn-server urls=" (count urls) " <redacted>>")))
  Object
  (toString [_] (str "#<ap2p/turn-server urls=" (count urls) " <redacted>>"))
  (toJSON [_] "<redacted>"))

(defn turn-server-urls [^TurnServer s] (.-urls s))
(defn turn-server-username [^TurnServer s] (.-username s))
(defn turn-server-credential [^TurnServer s] (.-credential s))

(defn make-turn-provider [{:keys [base-url origin-header host-header bearer-token proxy renew-before-seconds]}]
  (let [norm (str/replace (str base-url) #"/+$" "")]
    (when (and (onion-url? norm) (nil? proxy))
      (throw (js/Error. ".onion turn-credentials endpoint requires :proxy")))
    (RedactedProvider.
      {:base-url norm
       :origin-header origin-header
       :host-header host-header
       :bearer-token bearer-token
       :proxy proxy
       :renew-before-ms (* 1000 (max 0 (or renew-before-seconds 60)))
       :cached (atom [])
       :expires-at-ms (atom 0)}
      "ap2p/turn-provider")))

(defn turn-fetch-servers! [provider]
  (let [out (chan 1)
        now (js/Date.now)]
    (if (and (seq @(:cached provider)) (> (- @(:expires-at-ms provider) now) (:renew-before-ms provider)))
      (do (put! out {:servers @(:cached provider)}) (close! out))
      (a/go
        (try
          (let [hdrs (cond-> {}
                       (:host-header provider) (assoc "Host" (:host-header provider))
                       (:origin-header provider) (assoc "Origin" (:origin-header provider))
                       (:bearer-token provider) (assoc "Authorization" (str "Bearer " (:bearer-token provider))))
                url (str (:base-url provider) "/turn-credentials")
                r (a/<! (http-request! "GET" url hdrs nil (:proxy provider) 65536 15000))]
            (cond
              (:error r) (put! out r)
              (not (and (<= 200 (:status r)) (< (:status r) 300)))
              (put! out {:error (str "turn-credentials status " (:status r))})
              :else
              (let [parsed (w/parse-json-raw (w/vec->utf8 (:body r)))
                    inner (let [c (get parsed "credentials")] (if (map? c) c parsed))
                    raw-urls (let [u (get inner "urls")] (cond (sequential? u) u (string? u) [u] :else []))
                    urls (vec (filter #(and (string? %) (re-find #"(?i)^turns?:" %)) raw-urls))
                    username (get inner "username" "")
                    credential (get inner "credential" "")
                    raw-ttl (get inner "ttl" 3600)
                    ttl (if (and (number? raw-ttl) (js/Number.isFinite raw-ttl)) (max 60 (min raw-ttl 86400)) 3600)]
                (cond
                  (empty? urls) (put! out {:error "no valid turn:/turns: URLs in turn-credentials"})
                  (or (str/blank? username) (str/blank? credential)) (put! out {:error "empty TURN username or credential"})
                  :else (let [srvs [(TurnServer. urls username credential)]]
                          (reset! (:cached provider) srvs)
                          (reset! (:expires-at-ms provider) (+ (js/Date.now) (* ttl 1000)))
                          (put! out {:servers srvs}))))))
          (catch :default e
            (put! out {:error (ex-message e)})))
        (close! out)))
    out))

;; ---------------------------------------------------------------------------
;; Live Room over WebSocket + injectable RTC factory
;; ---------------------------------------------------------------------------

(def ^:private fatal-relay-error-codes
  #{"room-full" "too-many-rooms" "origin-not-allowed"
    "invalid-room" "invalid-peer" "app-suspended"})

(defn- normalize-cmd-event [cmd]
  (case (:type cmd)
    :emit-peer-verified {:type :peer-verified
                         :peer-id (:peer-id cmd)
                         :identity (:identity cmd)
                         :public-keys (:public-keys cmd)
                         :delegation (:delegation cmd)}
    :emit-identity-revoked {:type :identity-revoked
                            :root (:root cmd)
                            :tombstone (:tombstone cmd)}
    :emit-self-delegation-invalid {:type :self-delegation-invalid
                                   :reason (:reason cmd)}
    :emit-peer-left {:type :peer-left :peer-id (:peer-id cmd)}
    :emit-message {:type :message :from (:from cmd) :payload (:payload cmd)}
    :emit-binary {:type :binary :from (:from cmd) :data (w/b64->vec (:data-b64 cmd))}
    :emit-assembly-dropped {:type :assembly-dropped :from (:from cmd) :id (:id cmd) :reason (keyword (:reason cmd))}
    :emit-direct-policy-changed {:type :direct-policy-changed :peer-id (:peer-id cmd) :allow-direct (boolean (:allow-direct cmd))}
    :emit-media-epoch-changed {:type :media-epoch-changed
                               :peer-id (:peer-id cmd)
                               :epoch (:epoch cmd)
                               :gen (:gen cmd)
                               :purge-prior? (boolean (:purge-prior cmd))}
    :emit-media-signal {:type :media-signal
                        :from (:from cmd)
                        :payload (:payload cmd)}
    nil))

(def ^:private multi-connect-settle-ms 250)
(def ^:private max-state-events 4096)

(defn- data-event? [ev]
  (boolean (#{:message :binary :assembly-dropped :identity-revoked} (:type ev))))

;; Single FIFO unblocking buffer: bounds data events at max-data, preserves state events
;; in arrival order up to max-state, emits :events-dropped in causal sequence, and never
;; grows unboundedly if :events is unread.
(deftype RoomEventBuffer [^:mutable q ^:mutable data-cnt ^:mutable state-cnt ^:mutable dropped-cnt ^:mutable head-dropped-cnt max-data max-state]
  ap/UnblockingBuffer
  ap/Buffer
  (full? [_] false)
  (remove! [_]
    (cond
      (pos? head-dropped-cnt)
      (let [c head-dropped-cnt]
        (set! head-dropped-cnt 0)
        {:type :events-dropped :count c})
      (seq q)
      (let [ev (peek q)]
        (set! q (pop q))
        (cond
          (data-event? ev) (set! data-cnt (dec data-cnt))
          (= (:type ev) :events-dropped) nil
          :else (set! state-cnt (dec state-cnt)))
        ev)
      (pos? dropped-cnt)
      (let [c dropped-cnt]
        (set! dropped-cnt 0)
        {:type :events-dropped :count c})
      :else nil))
  (add!* [this ev]
    (if (data-event? ev)
      (if (and (< data-cnt max-data) (< (count q) (+ max-data max-state)))
        (do
          (when (pos? dropped-cnt)
            (set! q (conj q {:type :events-dropped :count dropped-cnt}))
            (set! dropped-cnt 0))
          (set! q (conj q ev))
          (set! data-cnt (inc data-cnt)))
        (set! dropped-cnt (inc dropped-cnt)))
      (do
        (when (pos? dropped-cnt)
          (set! q (conj q {:type :events-dropped :count dropped-cnt}))
          (set! dropped-cnt 0))
        (while (and (or (>= state-cnt max-state) (>= (count q) (+ max-data max-state)))
                    (seq q))
          (let [old (peek q)]
            (set! q (pop q))
            (cond
              (data-event? old) (do (set! data-cnt (dec data-cnt)) (set! head-dropped-cnt (inc head-dropped-cnt)))
              (= (:type old) :events-dropped) (set! head-dropped-cnt (+ head-dropped-cnt (:count old)))
              :else (do (set! state-cnt (dec state-cnt)) (set! head-dropped-cnt (inc head-dropped-cnt))))))
        (set! q (conj q ev))
        (set! state-cnt (inc state-cnt))))
    this)
  (close-buf! [_] nil)
  ICounted
  (-count [_] (+ (count q) (if (pos? dropped-cnt) 1 0))))

(defn- union-endpoint-rosters [rosters self-pid]
  (let [keys (vec (sort (keys rosters)))
        max-len (reduce (fn [acc k] (max acc (count (get rosters k)))) 0 keys)]
    (loop [pos 0 seen #{self-pid} out []]
      (if (or (>= pos max-len) (>= (count out) max-roster-peers))
        out
        (let [[next-seen next-out]
              (loop [ks keys s seen o out]
                (if-let [k (first ks)]
                  (let [p (get-in rosters [k pos])]
                    (cond
                      (or (nil? p) (not (valid-peer-id? p)) (contains? s p)) (recur (next ks) s o)
                      (>= (count o) max-roster-peers) [s o]
                      :else (recur (next ks) (conj s p) (conj o p))))
                  [s o]))]
          (recur (inc pos) next-seen next-out))))))

(defn- make-paced-sock [raw-send! buf-amt-fn raw-close! raw-terminate!]
  (let [utf8-enc (js/TextEncoder.)
        byte-len (fn [^string s]
                   (let [n (.-length s)]
                     (loop [i 0]
                       (if (< i n)
                         (if (>= (.charCodeAt s i) 128)
                           (.-byteLength (.encode utf8-enc s))
                           (recur (inc i)))
                         n))))
        pace-stride 32768
        window-max 65536
        max-queued-bytes (* 8 1024 1024)
        closed-p (atom false)
        pending-close (atom false)
        pong-supported (atom false)
        pong-grace-checked (atom false)
        wake-ping-written (atom false)
        rl-waiting (atom false)
        rl-probe-sent (atom false)
        rl-tm (atom nil)
        grace-tm (atom nil)
        drain-tm (atom nil)
        total-enq (atom 0)
        total-written (atom 0)
        acked-bytes (atom 0)
        last-ping-target (atom 0)
        queued-data (atom 0)
        pending-pings #js []
        prio-q #js []
        data-q #js []
        data-head (atom 0)
        push-ping! (fn [target wake?]
                     (when (>= (.-length pending-pings) 128) (.shift pending-pings))
                     (.push pending-pings #js {:t target :w (boolean wake?)})
                     (reset! last-ping-target target))
        stop-rl-tm! (fn []
                      (when-let [t @rl-tm] (js/clearTimeout t) (reset! rl-tm nil)))
        stop-tms! (fn []
                    (when-let [t @drain-tm] (js/clearTimeout t) (reset! drain-tm nil))
                    (when-let [t @grace-tm] (js/clearTimeout t) (reset! grace-tm nil))
                    (stop-rl-tm!))
        sched-rl-ref (atom nil)
        sched-rl! (fn [delay-ms]
                    (when (and (not @closed-p) @rl-waiting (nil? @rl-tm))
                      (let [t (js/setTimeout (fn []
                                               (reset! rl-tm nil)
                                               (when (and (not @closed-p) @rl-waiting)
                                                 (reset! rl-probe-sent true)
                                                 (try (raw-send! "{\"t\":\"ping\"}")
                                                      (catch :default _
                                                        (reset! closed-p true)
                                                        (stop-tms!)))
                                                 (when (and (not @closed-p) @rl-waiting)
                                                   (when-let [f @sched-rl-ref] (f 500)))))
                                             delay-ms)]
                        (when (and t (.-unref t)) (.unref t))
                        (reset! rl-tm t))))
        window-open? (fn []
                       (and (not @rl-waiting)
                            (< (buf-amt-fn) window-max)
                            (or (not @pong-supported)
                                (< (- @total-written @acked-bytes) window-max))))
        drained-data (fn [] (max 0 (- @total-enq (+ @queued-data (buf-amt-fn)))))
        flush-ref (atom nil)
        sched-drain! (fn []
                       (when (and (not @closed-p) (nil? @drain-tm))
                         (let [t (js/setTimeout (fn []
                                                  (reset! drain-tm nil)
                                                  (when-let [f @flush-ref] (f)))
                                                10)]
                           (when (and t (.-unref t)) (.unref t))
                           (reset! drain-tm t))))
        flush! (fn []
                 (when-not @closed-p
                   (loop []
                     (when (> (.-length prio-q) 0)
                       (let [^js p (.shift prio-q)]
                         (when (.-p p)
                           (if @rl-waiting
                             (do (reset! rl-probe-sent true)
                                 (when (.-w p) (reset! wake-ping-written true)))
                             (do (push-ping! @total-written (.-w p))
                                 (when (.-w p) (reset! wake-ping-written true)))))
                         (try (raw-send! (.-s p))
                              (catch :default _
                                (reset! closed-p true)
                                (stop-tms!)))
                         (when-not @closed-p (recur)))))
                   (when (and (not @closed-p) (not @rl-waiting))
                     (loop []
                       (when (and (not @rl-waiting) (< @data-head (.-length data-q)))
                         (cond
                           (and (not @pong-supported)
                                (not @pong-grace-checked)
                                (>= (- @total-written @acked-bytes) window-max))
                           (when (nil? @grace-tm)
                             (let [t (js/setTimeout (fn []
                                                      (reset! grace-tm nil)
                                                      (reset! pong-grace-checked true)
                                                      (when-let [f @flush-ref] (f)))
                                                    40)]
                               (when (and t (.-unref t)) (.unref t))
                               (reset! grace-tm t)))

                           (not (window-open?))
                           (when (>= (buf-amt-fn) window-max) (sched-drain!))

                           :else
                           (let [^js item (aget data-q @data-head)]
                             (swap! data-head inc)
                             (swap! queued-data #(max 0 (- % (.-b item))))
                             (try (raw-send! (.-s item))
                                  (swap! total-written + (.-b item))
                                  (when (and (or @pong-supported (not @pong-grace-checked))
                                             (>= (- @total-written @last-ping-target) pace-stride))
                                    (push-ping! @total-written false)
                                    (raw-send! "{\"t\":\"ping\"}"))
                                  (catch :default _
                                    (reset! closed-p true)
                                    (stop-tms!)))
                             (when-not @closed-p (recur)))))))
                   (when (and (not @closed-p) (>= @data-head (.-length data-q)))
                     (set! (.-length data-q) 0)
                     (reset! data-head 0)
                     (when (and @pending-close (= (.-length prio-q) 0))
                       (reset! closed-p true)
                       (stop-tms!)
                       (raw-close!)))))]
    (reset! sched-rl-ref sched-rl!)
    (reset! flush-ref flush!)
    {:send! (fn [d]
              (when (and (not @closed-p) (not @pending-close))
                (let [b (byte-len d)]
                  (if (> (+ @queued-data b) max-queued-bytes)
                    (do
                      (reset! closed-p true)
                      (reset! pending-close false)
                      (set! (.-length prio-q) 0)
                      (set! (.-length data-q) 0)
                      (set! (.-length pending-pings) 0)
                      (reset! data-head 0)
                      (reset! queued-data 0)
                      (reset! rl-waiting false)
                      (reset! rl-probe-sent false)
                      (stop-tms!)
                      (raw-terminate!))
                    (let [need-grace? (and (not @pong-supported)
                                           (not @pong-grace-checked)
                                           (>= (- @total-written @acked-bytes) window-max))]
                      (swap! total-enq + b)
                      (if (and (>= @data-head (.-length data-q))
                               (= (.-length prio-q) 0)
                               (not need-grace?)
                               (window-open?))
                        (do
                          (raw-send! d)
                          (swap! total-written + b)
                          (when (and (or @pong-supported (not @pong-grace-checked))
                                     (>= (- @total-written @last-ping-target) pace-stride))
                            (push-ping! @total-written false)
                            (raw-send! "{\"t\":\"ping\"}")))
                        (do
                          (.push data-q #js {:s d :b b})
                          (swap! queued-data + b)
                          (flush!))))))))
     :send-priority! (fn
                       ([d]
                        (when (and (not @closed-p) (not @pending-close) (< (.-length prio-q) 64))
                          (let [is-ping? (= d "{\"t\":\"ping\"}")]
                            (if (= (.-length prio-q) 0)
                              (do (when is-ping?
                                    (if @rl-waiting
                                      (reset! rl-probe-sent true)
                                      (push-ping! @total-written false)))
                                  (raw-send! d))
                              (do (.push prio-q #js {:s d :p is-ping? :w false})
                                  (sched-drain!))))))
                       ([d wake-ping?]
                        (when (and (not @closed-p) (not @pending-close) (< (.-length prio-q) 64))
                          (let [is-ping? (= d "{\"t\":\"ping\"}")]
                            (if (= (.-length prio-q) 0)
                              (do (when is-ping?
                                    (if @rl-waiting
                                      (do (reset! rl-probe-sent true)
                                          (when wake-ping? (reset! wake-ping-written true)))
                                      (do (push-ping! @total-written wake-ping?)
                                          (when wake-ping? (reset! wake-ping-written true)))))
                                  (raw-send! d))
                              (do (.push prio-q #js {:s d :p is-ping? :w (boolean wake-ping?)})
                                  (sched-drain!)))))))
     :on-pong! (fn []
                 (let [was-pong? @pong-supported]
                   (reset! pong-supported true)
                   (when-let [t @grace-tm] (js/clearTimeout t) (reset! grace-tm nil))
                   (when (and (not was-pong?) @pong-grace-checked)
                     (set! (.-length pending-pings) 0)
                     (reset! acked-bytes @total-written)
                     (reset! last-ping-target @total-written))
                   (if @rl-waiting
                     (let [sat? (or @wake-ping-written @rl-probe-sent)]
                       (reset! wake-ping-written false)
                       (when @rl-probe-sent
                         (reset! rl-waiting false)
                         (reset! rl-probe-sent false)
                         (stop-rl-tm!)
                         (set! (.-length pending-pings) 0)
                         (reset! acked-bytes @total-written)
                         (reset! last-ping-target @total-written)
                         (flush!))
                       sat?)
                     (let [sat? (if (> (.-length pending-pings) 0)
                                  (let [^js entry (.shift pending-pings)]
                                    (when (> (.-t entry) @acked-bytes) (reset! acked-bytes (.-t entry)))
                                    (or (.-w entry) @wake-ping-written))
                                  (do (reset! acked-bytes @total-written) true))]
                       (reset! wake-ping-written false)
                       (flush!)
                       sat?))))
     :on-rate-limited! (fn []
                         (reset! pong-supported true)
                         (when-let [t @grace-tm] (js/clearTimeout t) (reset! grace-tm nil))
                         (set! (.-length pending-pings) 0)
                         (reset! acked-bytes @total-written)
                         (reset! last-ping-target @total-written)
                         (when-not @rl-waiting
                           (reset! rl-waiting true)
                           (reset! rl-probe-sent false)
                           (sched-rl! 250)))
     :progress-snapshot (fn []
                          (if @pong-supported
                            {:pong? true :val @acked-bytes}
                            {:pong? false :val (drained-data)}))
     :dispose! (fn []
                 (when-not @closed-p
                   (reset! closed-p true)
                   (reset! pending-close false)
                   (set! (.-length prio-q) 0)
                   (set! (.-length data-q) 0)
                   (set! (.-length pending-pings) 0)
                   (reset! data-head 0)
                   (reset! queued-data 0)
                   (reset! rl-waiting false)
                   (reset! rl-probe-sent false)
                   (stop-tms!)))
     :close! (fn []
               (when-not @closed-p
                 (loop []
                   (when (> (.-length prio-q) 0)
                     (let [^js p (.shift prio-q)]
                       (when (try (raw-send! (.-s p)) true (catch :default _ false))
                         (recur)))))
                 (reset! closed-p true)
                 (reset! pending-close false)
                 (set! (.-length prio-q) 0)
                 (set! (.-length data-q) 0)
                 (set! (.-length pending-pings) 0)
                 (reset! data-head 0)
                 (reset! queued-data 0)
                 (reset! rl-waiting false)
                 (reset! rl-probe-sent false)
                 (stop-tms!)
                 (raw-close!)))
     :terminate! (fn []
                   (reset! closed-p true)
                   (reset! pending-close false)
                   (set! (.-length prio-q) 0)
                   (set! (.-length data-q) 0)
                   (set! (.-length pending-pings) 0)
                   (reset! data-head 0)
                   (reset! queued-data 0)
                   (reset! rl-waiting false)
                   (reset! rl-probe-sent false)
                   (stop-tms!)
                   (raw-terminate!))
     :on-close-fn (atom nil)}))

(defn join-room [{:keys [ws-url endpoints config secret peer-id identity ip-privacy has-turn? limits cover-traffic host-header origin-header proxy allow-proxy-with-rtc? rtc-factory allows-direct? revocations pinned-roots auto-reconnect max-reconnect-delay-ms ping-timeout-ms wake-probe-timeout-ms]
                  :or {auto-reconnect true max-reconnect-delay-ms 30000 ping-timeout-ms 12000 wake-probe-timeout-ms 3500}}]
  (let [out (chan 1)
        privacy (or ip-privacy :trusted-direct)
        multi? (> (count endpoints) 1)
        resolved-eps (if (seq endpoints)
                       (mapv (fn [ep]
                               {:ws-url (:ws-url ep)
                                :host-header (if multi? (:host-header ep) (or (:host-header ep) host-header))
                                :origin-header (or (:origin-header ep) origin-header)
                                :proxy (or (:proxy ep) proxy)})
                             endpoints)
                       (when ws-url
                         [{:ws-url ws-url
                           :host-header host-header
                           :origin-header origin-header
                           :proxy proxy}]))
        any-proxy? (boolean (some :proxy resolved-eps))]
    (cond
      (empty? resolved-eps)
      (do (put! out {:error "at least one room endpoint is required"})
          (close! out)
          out)
      (some #(str/blank? (:ws-url %)) resolved-eps)
      (do (put! out {:error "room endpoint :ws-url must not be empty"})
          (close! out)
          out)
      (some #(and (onion-url? (:ws-url %)) (nil? (:proxy %))) resolved-eps)
      (do (put! out {:error ".onion room endpoint requires :proxy"})
          (close! out)
          out)
      (and any-proxy? (some #(nil? (:proxy %)) resolved-eps))
      (do (put! out {:error "cannot mix proxied and direct room endpoints"})
          (close! out)
          out)
      (and any-proxy? (not= privacy :ws-only) (not (true? allow-proxy-with-rtc?)))
      (do (put! out {:error "proxy requires :ws-only ip-privacy unless :allow-proxy-with-rtc? is true"})
          (close! out)
          out)
      (and (not (node?)) (some #(or (:proxy %) (:host-header %) (:origin-header %)) resolved-eps))
      (do (put! out {:error "proxy, host-header, and origin-header require Node.js runtime"})
          (close! out)
          out)
      (and revocations identity
           (when-let [cert (w/identity-delegation identity)]
             (w/revocation-cert-revoked? revocations config cert)))
      (do (put! out {:error "local delegated identity is revoked"})
          (close! out)
          out)
      :else
      (let [pid (or peer-id (w/generate-peer-id))
            engine (w/make-room-engine config secret pid identity privacy (boolean has-turn?) limits cover-traffic (js/Date.now))
            init-res (try
                       (let [lg (when revocations
                                  (when identity
                                    (try
                                      (w/revocation-observe-root! revocations (:hex (w/identity-effective-fingerprint identity)))
                                      (catch :default _ nil)))
                                  (doseq [rh pinned-roots]
                                    (w/revocation-pin-root! revocations rh))
                                  (w/room-engine-import-revocations-store! engine (js/Date.now) revocations)
                                  (when identity
                                    (try
                                      (w/room-engine-export-revocations! engine revocations)
                                      (catch :default _ nil)))
                                  (w/revocation-generation revocations))]
                         (doseq [rh pinned-roots]
                           (w/room-engine-pin-root! engine rh))
                         {:ok true :last-rev-gen (or lg 0)})
                       (catch :default e
                         (w/close! engine)
                         {:error (ex-message e)}))]
        (if (:error init-res)
          (do (put! out {:error (:error init-res)})
              (close! out)
              out)
          (let [last-rev-gen (atom (:last-rev-gen init-res))
                cached-rev-json (atom nil)
                tick-ms (w/room-engine-tick-ms engine)
                room-id (w/room-engine-id engine)
                events (chan (RoomEventBuffer. (.-EMPTY cljs.core/PersistentQueue) 0 0 0 0 512 max-state-events))
            closed? (atom false)
            ws-closed-emitted? (atom false)
            listeners (atom #{})
            safe-put! (fn [ev]
                        (when (some? ev)
                          (doseq [f @listeners]
                            (try (f ev) (catch :default _ nil)))
                          (when-not @closed?
                            (try (put! events ev) (catch :default _ nil)))))
            emit-ws-closed-once! (fn
                                   ([] (when (and (not @closed?) (compare-and-set! ws-closed-emitted? false true))
                                         (safe-put! {:type :connection-status :status {:state :closed :reason "ws_closed"}})
                                         (safe-put! {:type :ws-closed})))
                                   ([reason] (when (and (not @closed?) (compare-and-set! ws-closed-emitted? false true))
                                               (safe-put! {:type :connection-status :status {:state :closed :reason reason}})
                                               (safe-put! {:type :ws-closed}))))
            auto-reconnect? (boolean auto-reconnect)
            max-delay-ms (max 250 (or max-reconnect-delay-ms 30000))
            eff-ping-timeout-ms (max 200 (or ping-timeout-ms 12000))
            eff-wake-probe-ms (max 100 (or wake-probe-timeout-ms 3500))
            open-sockets (atom {})
            socket-opened-at (atom {})
            ping-deadlines (atom {})
            wake-probe-active (atom #{})
            probe-timers (atom {})
            connecting-eps (atom #{})
            connect-gens (atom {})
            next-connect-gen (atom 1)
            connecting-aborts (atom {})
            peer-pc-gens (atom {})
            reconnect-timers (atom {})
            reconnect-attempts (atom {})
            fatal-eps (atom #{})
            peer-transports (atom {})
            peer-fps (atom {})
            peer-keys (atom {})
            endpoint-rosters (atom {})
            pending-initial (atom (count resolved-eps))
            peers (atom {})
            feed! (atom nil)
            emit-joined-status! (fn []
                                  (when-not @closed?
                                    (reset! ws-closed-emitted? false)
                                    (safe-put! {:type :connection-status
                                                :status {:state :joined
                                                         :active-endpoints (count @open-sockets)
                                                         :total-endpoints (count resolved-eps)}})))
            refresh-peer-transport! (fn [target]
                                      (when-not @closed?
                                        (if-let [t (w/room-engine-peer-transport engine target)]
                                          (when (not= (get @peer-transports target) t)
                                            (swap! peer-transports assoc target t)
                                            (safe-put! {:type :peer-transport-changed :peer-id target :transport t}))
                                          (swap! peer-transports dissoc target))))
            flush-pending-cmds! (fn [dispatch-fn]
                                  (when-not @closed?
                                    (try
                                      (let [pcmds (w/room-engine-drain-pending-commands! engine)]
                                        (when (seq pcmds) (dispatch-fn pcmds)))
                                      (catch :default _ nil))))
            send-signal! (fn [_to frame-str]
                           (doseq [[_ sock] @open-sockets]
                             (try ((:send! sock) frame-str) (catch :default _ nil))))
            dispatch! (fn [cmds]
                        (let [trust-updates (atom [])]
                          (doseq [cmd cmds]
                            (try
                              (case (:type cmd)
                                :send-ws-signal
                                (let [pv (try (w/parse-json-raw (:payload cmd)) (catch :default _ (:payload cmd)))]
                                  (send-signal! (:to cmd) (w/json-str {"t" "signal" "to" (:to cmd) "payload" pv})))
                                :send-dc-text
                                (when-let [a (get @peers (:to cmd))] (when-let [f (:send-text! a)] (f (:text cmd))))
                                :send-dc-binary
                                (when-let [a (get @peers (:to cmd))] (when-let [f (:send-binary! a)] (f (w/b64->vec (:data-b64 cmd)))))
                                :create-peer-connection
                                (when rtc-factory
                                  (let [remote (:peer-id cmd)
                                        _ (when-let [old (get @peers remote)]
                                            (swap! peers dissoc remote)
                                            (when-let [f (:close! old)] (try (f) (catch :default _ nil))))
                                        pc-gen (swap! peer-pc-gens update remote #(inc (or % 0)))
                                        adapter (rtc-factory {:peer-id remote
                                                              :channel-label (:channel-label cmd)
                                                              :relay-only? (boolean (:relay-only cmd))
                                                              :ice-restart? (boolean (:ice-restart cmd))})
                                        active? (fn [] (and (= (get @peer-pc-gens remote) (get pc-gen remote))
                                                            (identical? (get @peers remote) adapter)))]
                                    (when-let [reg (:register! adapter)]
                                      (reg {:on-local-offer (fn [sdp] (when (active?) (@feed! {"type" "local_offer" "peer_id" remote "sdp" sdp})))
                                            :on-local-answer (fn [sdp] (when (active?) (@feed! {"type" "local_answer" "peer_id" remote "sdp" sdp})))
                                            :on-local-ice (fn [c] (when (active?) (@feed! {"type" "local_ice_candidate" "peer_id" remote
                                                                                           "candidate" (:candidate c) "sdp_mid" (:sdp-mid c)
                                                                                           "sdp_mline_index" (:sdp-mline-index c)})))
                                            :on-dc-open (fn [] (when (active?) (@feed! {"type" "dc_open" "peer_id" remote})))
                                            :on-dc-closed (fn [] (when (active?) (@feed! {"type" "dc_closed" "peer_id" remote})))
                                            :on-dc-text (fn [txt] (when (active?) (@feed! {"type" "dc_text" "from" remote "text" txt})))
                                            :on-dc-binary (fn [bs] (when (active?) (@feed! {"type" "dc_binary" "from" remote "data_b64" (w/bytes->b64 bs)})))}))
                                    (swap! peers assoc remote adapter)))
                                :create-offer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:create-offer! a)] (f)))
                                :create-answer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:create-answer! a)] (f (:remote-sdp cmd))))
                                :set-remote-answer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:set-remote-answer! a)] (f (:remote-sdp cmd))))
                                :add-ice-candidate (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:add-ice-candidate! a)] (f (when (:candidate cmd) {:candidate (:candidate cmd) :sdp-mid (:sdp-mid cmd) :sdp-mline-index (:sdp-mline-index cmd)}))))
                                :close-peer-connection (let [remote (:peer-id cmd)]
                                                         (swap! peer-pc-gens update remote #(inc (or % 0)))
                                                         (when-let [a (get @peers remote)]
                                                           (swap! peers dissoc remote)
                                                           (when-let [f (:close! a)] (f)))
                                                         (refresh-peer-transport! remote))
                                :emit-peer-verified (let [rpid (:peer-id cmd)
                                                          id-fp (:identity cmd)
                                                          pks (w/room-engine-peer-public-keys engine rpid)]
                                                      (when id-fp (swap! peer-fps assoc rpid id-fp))
                                                      (when pks (swap! peer-keys assoc rpid pks))
                                                      (when (and revocations id-fp)
                                                        (try
                                                          (w/room-engine-export-revocations! engine revocations)
                                                          (catch :default _ nil)))
                                                      (safe-put! (normalize-cmd-event (assoc cmd :public-keys pks)))
                                                      (refresh-peer-transport! rpid)
                                                      (let [ok? (if allows-direct?
                                                                  (try (true? (allows-direct? rpid id-fp))
                                                                       (catch :default _ false))
                                                                  false)]
                                                        (swap! trust-updates conj [rpid ok?])))
                                :emit-peer-left (do
                                                  (swap! peer-pc-gens update (:peer-id cmd) #(inc (or % 0)))
                                                  (swap! peer-transports dissoc (:peer-id cmd))
                                                  (swap! peer-fps dissoc (:peer-id cmd))
                                                  (swap! peer-keys dissoc (:peer-id cmd))
                                                  (safe-put! (normalize-cmd-event cmd)))
                                :emit-direct-policy-changed (do
                                                              (safe-put! (normalize-cmd-event cmd))
                                                              (refresh-peer-transport! (:peer-id cmd)))
                                :emit-identity-revoked (do
                                                         (when revocations
                                                           (try
                                                             (w/room-engine-export-revocations! engine revocations)
                                                             (catch :default _ nil)))
                                                         (safe-put! (normalize-cmd-event cmd)))
                                (safe-put! (normalize-cmd-event cmd)))
                              (catch :default _ nil)))
                          (doseq [[target trusted?] @trust-updates]
                            (@feed! {"type" "set_peer_direct_trust" "peer_id" target "trusted" trusted?}))))
            handle-feed! (fn [input]
                           (when-not @closed?
                             (dispatch! (w/room-engine-handle! engine (js/Date.now) input))
                             (let [ty (get input "type")
                                   tpid (get input "peer_id")]
                               (when (and (or (= ty "dc_open") (= ty "dc_closed")) (string? tpid))
                                 (refresh-peer-transport! tpid)))))
            _ (reset! feed! handle-feed!)
            clear-ping-state! (fn [idx]
                                (swap! ping-deadlines dissoc idx)
                                (swap! wake-probe-active disj idx)
                                (when-let [tm (get @probe-timers idx)]
                                  (js/clearTimeout tm)
                                  (swap! probe-timers dissoc idx)))
            on-ep-close-ref (atom nil)
            arm-ping-deadline! (fn [idx sock-obj wake-probe?]
                                 (let [now (js/Date.now)
                                       timeout-ms (if wake-probe? eff-wake-probe-ms eff-ping-timeout-ms)
                                       new-deadline (+ now timeout-ms)
                                       _ (when wake-probe? (swap! wake-probe-active conj idx))
                                       existing (get @ping-deadlines idx)]
                                   (when (or (nil? existing) (< new-deadline (:deadline existing)))
                                       (let [armed-at (or (:armed-at existing) now)
                                             base (or (:baseline existing)
                                                      ((:progress-snapshot sock-obj)))
                                             entry {:armed-at armed-at
                                                    :deadline new-deadline
                                                    :window-ms timeout-ms
                                                    :baseline base}]
                                         (swap! ping-deadlines assoc idx entry)
                                         (when-let [old-tm (get @probe-timers idx)]
                                           (js/clearTimeout old-tm))
                                         (letfn [(schedule! [wait-ms]
                                                   (let [tm (js/setTimeout
                                                             (fn []
                                                               (swap! probe-timers dissoc idx)
                                                               (when-let [cur (get @ping-deadlines idx)]
                                                                 (when (and (not @closed?)
                                                                            (= (get @open-sockets idx) sock-obj))
                                                                   (let [now2 (js/Date.now)
                                                                         elapsed (- now2 (:armed-at cur))
                                                                         cur-prog ((:progress-snapshot sock-obj))
                                                                         base-prog (:baseline cur)
                                                                         max-ext 30000
                                                                         prog? (if (not= (:pong? cur-prog) (:pong? base-prog))
                                                                                 (< elapsed max-ext)
                                                                                 (> (:val cur-prog) (:val base-prog)))]
                                                                     (if (and prog? (< elapsed max-ext))
                                                                       (let [next-wait (min (:window-ms cur) (- max-ext elapsed))]
                                                                         (swap! ping-deadlines assoc idx
                                                                                (assoc cur
                                                                                       :baseline cur-prog
                                                                                       :deadline (+ now2 next-wait)))
                                                                         (schedule! next-wait))
                                                                       (let [was-wake? (contains? @wake-probe-active idx)]
                                                                         (clear-ping-state! idx)
                                                                         (when-let [f @on-ep-close-ref]
                                                                           (f idx sock-obj true was-wake?))))))))
                                                             wait-ms)]
                                                     (when (and tm (.-unref tm)) (.unref tm))
                                                     (swap! probe-timers assoc idx tm)))]
                                           (schedule! timeout-ms))))))
            on-msg (fn [idx sock-obj raw-text]
                     (when (and (not @closed?) (= (get @open-sockets idx) sock-obj))
                       (try
                         (when-let [msg (w/parse-json-raw raw-text)]
                           (when (map? msg)
                             (let [kind (or (get msg "t") (get msg "type"))
                                   rate-limited-err? (and (= kind "error")
                                                          (#{"rate-limited" "app-rate-limited"} (get msg "code")))]
                               (if (= kind "pong")
                                 (let [sat? ((:on-pong! sock-obj))]
                                   (when (or sat? (not (contains? @wake-probe-active idx)))
                                     (clear-ping-state! idx))
                                   (swap! reconnect-attempts assoc idx 0))
                                 (do
                                   (if rate-limited-err?
                                     (do ((:on-rate-limited! sock-obj))
                                         (clear-ping-state! idx))
                                     (when-not (contains? @wake-probe-active idx)
                                       (clear-ping-state! idx)))
                                   (case kind
                                     "error" (let [code (or (get msg "code") "unknown")
                                             emsg (get msg "message")]
                                         (if (contains? fatal-relay-error-codes code)
                                           (do
                                             (swap! fatal-eps conj idx)
                                             (when-let [tm (get @reconnect-timers idx)]
                                               (js/clearTimeout tm)
                                               (swap! reconnect-timers dissoc idx)))
                                           (swap! reconnect-attempts update idx #(max 1 (inc (or % 0)))))
                                         (safe-put! {:type :relay-error :code code :message emsg :endpoint-index idx}))
                               "peers" (let [raw-peers (get msg "peers")]
                                         (swap! reconnect-attempts assoc idx 0)
                                         (when (sequential? raw-peers)
                                           (swap! endpoint-rosters assoc idx
                                                  (vec (take max-roster-peers
                                                             (filter #(and (valid-peer-id? %) (not= % pid)) raw-peers))))
                                           (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)})))
                               "peer-joined" (let [p (get msg "peer")]
                                               (when (and (valid-peer-id? p) (not= p pid))
                                                 (swap! endpoint-rosters update idx
                                                        (fn [cur]
                                                          (let [v (vec (or cur []))]
                                                            (if (or (some #{p} v) (>= (count v) max-roster-peers))
                                                              v
                                                              (conj v p)))))
                                                 (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)})))
                               "peer-left" (let [p (get msg "peer")]
                                             (when (string? p)
                                               (swap! endpoint-rosters update idx (fn [cur] (vec (remove #{p} (or cur [])))))
                                               (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)})))
                                                              "signal" (let [from (get msg "from")
                                                                             has-pl? (contains? msg "payload")
                                                                             pl (get msg "payload")]
                                                                         (when (and (string? from) has-pl?)
                                                                           (let [pl-str (if (string? pl) pl (.stringify js/JSON (clj->js pl)))]
                                                                             (handle-feed! {"type" "ws_signal" "from" from "payload" pl-str}))))
                                                              nil))))))
                         (catch :default _ nil))))
            schedule-reconnect-fn (atom nil)
            alloc-connect-gen! (fn [idx]
                                 (let [g (swap! next-connect-gen inc)]
                                   (swap! connect-gens assoc idx g)
                                   g))
            open-ep-ws! (fn [idx ep gen on-open-cb on-fail-cb]
                          (let [stale? (fn [] (or @closed? (contains? @fatal-eps idx) (not= (get @connect-gens idx) gen)))]
                          (if (node?)
                            (let [WS (js/require "ws")
                                  ep-url (:ws-url ep)
                                  hdrs (cond-> {}
                                         (:host-header ep) (assoc "Host" (:host-header ep))
                                         (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                  u (parse-url ep-url)
                                  connect-ws (fn [^js sock]
                                               (if (stale?)
                                                 (do (when sock (try (.destroy sock) (catch :default _ nil)))
                                                     (on-fail-cb idx gen "connect superseded"))
                                                 (let [opts (clj->js (cond-> {:headers hdrs
                                                                              :maxPayload 1048576
                                                                              :handshakeTimeout 10000}
                                                                       sock (assoc :createConnection (fn [] sock))))
                                                       ^js ws (WS. ep-url opts)
                                                       sock-obj (make-paced-sock
                                                                  (fn [d] (.send ws d))
                                                                  (fn [] (let [v (.-bufferedAmount ws)] (if (number? v) v 0)))
                                                                  (fn [] (.close ws))
                                                                  (fn [] (try (.terminate ws) (catch :default _ (try (.close ws) (catch :default _ nil))))))
                                                       opened? (atom false)
                                                       failed? (atom false)
                                                       fail-once! (fn [msg]
                                                                    (when (compare-and-set! failed? false true)
                                                                      (when-not @opened?
                                                                        (on-fail-cb idx gen msg))))
                                                       abort-fn (fn []
                                                                  (fail-once! "connect cancelled")
                                                                  (try (.terminate ws) (catch :default _ (try (.close ws) (catch :default _ nil)))))]
                                                   (swap! connecting-aborts assoc idx abort-fn)
                                                   (.on ws "error" (fn [e]
                                                                     (when (identical? (get @connecting-aborts idx) abort-fn)
                                                                       (swap! connecting-aborts dissoc idx))
                                                                     (fail-once! (or (.-message e) (str e)))))
                                                   (.once ws "open" (fn []
                                                                      (reset! opened? true)
                                                                      (when (identical? (get @connecting-aborts idx) abort-fn)
                                                                        (swap! connecting-aborts dissoc idx))
                                                                      (if (stale?)
                                                                        (try (.close ws) (catch :default _ nil))
                                                                        (do
                                                                          (.on ws "message" (fn [data] (on-msg idx sock-obj (if (string? data) data (.toString data "utf8")))))
                                                                          (.on ws "close" (fn [] (when-let [f @(:on-close-fn sock-obj)] (f))))
                                                                          (on-open-cb idx gen sock-obj))))))))]
                              (if (:proxy ep)
                                (let [cancelled? (atom false)
                                      pre-abort (fn [] (reset! cancelled? true))]
                                  (swap! connecting-aborts assoc idx pre-abort)
                                  (-> (open-proxied-socket (:hostname u) (:port u) (:tls? u) (:proxy ep))
                                      (.then (fn [^js sock]
                                               (when (identical? (get @connecting-aborts idx) pre-abort)
                                                 (swap! connecting-aborts dissoc idx))
                                               (if (or @cancelled? (stale?))
                                                 (do (when sock (try (.destroy sock) (catch :default _ nil)))
                                                     (on-fail-cb idx gen "connect superseded"))
                                                 (connect-ws sock))))
                                      (.catch (fn [e]
                                                (when (identical? (get @connecting-aborts idx) pre-abort)
                                                  (swap! connecting-aborts dissoc idx))
                                                (on-fail-cb idx gen (or (.-message e) (str e)))))))
                                (try
                                  (connect-ws nil)
                                  (catch :default e
                                    (on-fail-cb idx gen (or (.-message e) (str e)))))))
                            (try
                              (let [^js ws (js/WebSocket. (:ws-url ep))
                                    sock-obj (make-paced-sock
                                               (fn [d] (.send ws d))
                                               (fn [] (let [v (.-bufferedAmount ws)] (if (number? v) v 0)))
                                               (fn [] (.close ws))
                                               (fn [] (try (.close ws) (catch :default _ nil))))
                                    opened? (atom false)
                                    failed? (atom false)
                                    fail-once! (fn [msg]
                                                 (when (compare-and-set! failed? false true)
                                                   (when-not @opened?
                                                     (on-fail-cb idx gen msg))))
                                    abort-fn (fn []
                                               (fail-once! "connect cancelled")
                                               (try (.close ws) (catch :default _ nil)))]
                                (swap! connecting-aborts assoc idx abort-fn)
                                (set! (.-onerror ws) (fn [e]
                                                       (when (identical? (get @connecting-aborts idx) abort-fn)
                                                         (swap! connecting-aborts dissoc idx))
                                                       (fail-once! (str e))))
                                (set! (.-onopen ws) (fn []
                                                      (reset! opened? true)
                                                      (when (identical? (get @connecting-aborts idx) abort-fn)
                                                        (swap! connecting-aborts dissoc idx))
                                                      (if (stale?)
                                                        (try (.close ws) (catch :default _ nil))
                                                        (do
                                                          (set! (.-onmessage ws) (fn [ev] (when (string? (.-data ev)) (on-msg idx sock-obj (.-data ev)))))
                                                          (set! (.-onclose ws) (fn [] (when-let [f @(:on-close-fn sock-obj)] (f))))
                                                          (on-open-cb idx gen sock-obj))))))
                              (catch :default e
                                (on-fail-cb idx gen (or (.-message e) (str e))))))))
            attempt-reconnect-ref (atom nil)
            on-ep-close (fn
                          ([idx sock-obj] (when-let [f @on-ep-close-ref] (f idx sock-obj false false)))
                          ([idx sock-obj abort? immediate-reconnect?]
                           (when (and (not @closed?) (= (get @open-sockets idx) sock-obj))
                             (clear-ping-state! idx)
                             (swap! open-sockets dissoc idx)
                             (swap! socket-opened-at dissoc idx)
                             (try
                               (if abort?
                                 ((:terminate! sock-obj))
                                 ((:dispose! sock-obj)))
                               (catch :default _ nil))
                             (when (contains? @endpoint-rosters idx)
                               (swap! endpoint-rosters dissoc idx)
                               (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)}))
                             (cond
                               (and immediate-reconnect? (not (contains? @fatal-eps idx)) (< idx (count resolved-eps)))
                               (do
                                 (when-let [tm (get @reconnect-timers idx)]
                                   (js/clearTimeout tm)
                                   (swap! reconnect-timers dissoc idx))
                                 (let [ab (get @connecting-aborts idx)]
                                   (swap! connecting-aborts dissoc idx)
                                   (alloc-connect-gen! idx)
                                   (swap! connecting-eps disj idx)
                                   (when ab (try (ab) (catch :default _ nil))))
                                 (swap! reconnect-attempts assoc idx 0)
                                 (when (empty? @open-sockets)
                                   (safe-put! {:type :connection-status :status {:state :reconnecting :attempt 1}}))
                                 (when-let [ar @attempt-reconnect-ref] (ar idx)))
                               (and auto-reconnect? (not (contains? @fatal-eps idx)))
                               (when-let [sr @schedule-reconnect-fn] (sr idx))
                               (and (empty? @open-sockets) (zero? @pending-initial) (empty? @reconnect-timers) (empty? @connecting-eps))
                               (emit-ws-closed-once! (if (empty? @fatal-eps) "ws_closed" "relay_rejected"))))))
            _ (reset! on-ep-close-ref on-ep-close)
            attempt-reconnect! (fn [idx]
                                 (let [ep (nth resolved-eps idx nil)]
                                   (when (and ep (not @closed?) (not (contains? @fatal-eps idx))
                                              (not (contains? @open-sockets idx)) (not (contains? @connecting-eps idx)))
                                     (swap! connecting-eps conj idx)
                                     (let [gen (alloc-connect-gen! idx)
                                           done-ch (chan 1)]
                                       (open-ep-ws! idx ep gen
                                                    (fn [i g sock-obj]
                                                      (if (or @closed? (contains? @fatal-eps i) (not= (get @connect-gens i) g) (contains? @open-sockets i))
                                                        (do (when (= (get @connect-gens i) g) (swap! connecting-eps disj i))
                                                            (try ((:close! sock-obj)) (catch :default _ nil))
                                                            (put! done-ch :skipped) (close! done-ch))
                                                        (do
                                                          (reset! (:on-close-fn sock-obj) #(on-ep-close i sock-obj))
                                                          (swap! open-sockets assoc i sock-obj)
                                                          (swap! socket-opened-at assoc i (js/Date.now))
                                                          (swap! connecting-eps disj i)
                                                          (try ((:send! sock-obj) (w/json-str {"t" "join" "room" room-id "peer" pid}))
                                                               ((:send-priority! sock-obj) "{\"t\":\"ping\"}" false)
                                                               (catch :default _ nil))
                                                          (emit-joined-status!)
                                                          (put! done-ch :ok) (close! done-ch))))
                                                    (fn [i g _err]
                                                      (when (= (get @connect-gens i) g)
                                                        (swap! connecting-eps disj i)
                                                        (cond
                                                          (and (not @closed?) auto-reconnect? (not (contains? @fatal-eps i)) (not (contains? @open-sockets i)))
                                                          (when-let [sr @schedule-reconnect-fn] (sr i))
                                                          (and (not @closed?) (empty? @open-sockets) (zero? @pending-initial)
                                                               (empty? @reconnect-timers) (empty? @connecting-eps))
                                                          (emit-ws-closed-once! (if (empty? @fatal-eps) "ws_closed" "relay_rejected"))))
                                                      (put! done-ch :err) (close! done-ch)))
                                       done-ch))))
            _ (reset! attempt-reconnect-ref attempt-reconnect!)
            _ (reset! schedule-reconnect-fn
                      (fn [idx]
                        (when (and (not @closed?) auto-reconnect? (not (contains? @fatal-eps idx))
                                   (not (contains? @open-sockets idx)) (not (contains? @connecting-eps idx))
                                   (not (contains? @reconnect-timers idx)))
                          (let [attempt (inc (or (get @reconnect-attempts idx) 0))
                                _ (swap! reconnect-attempts assoc idx attempt)
                                _ (when (empty? @open-sockets)
                                    (safe-put! {:type :connection-status :status {:state :reconnecting :attempt attempt}}))
                                base (min max-delay-ms (* 500 (js/Math.pow 2 (max 0 (dec attempt)))))
                                delay-ms (max 100 (js/Math.floor (* base (+ 0.75 (* 0.5 (js/Math.random))))))
                                tm (js/setTimeout (fn []
                                                    (swap! reconnect-timers dissoc idx)
                                                    (attempt-reconnect! idx))
                                                  delay-ms)]
                            (when (and tm (.-unref tm)) (.unref tm))
                            (swap! reconnect-timers assoc idx tm)))))
            tick-timer (atom nil)
            ping-timer (atom nil)
            media-session-active? (atom false)
            room-map {:room-id room-id
                      :peer-id pid
                      :pubsub-topic (w/room-engine-pubsub engine)
                      :events events
                      :self-delegation-usable? (fn [] (if @closed? false (w/room-engine-self-delegation-usable? engine (js/Date.now))))
                      :send-msg! (fn [payload]
                                   (when (and (not @closed?) (not (w/room-engine-self-delegation-usable? engine (js/Date.now))))
                                     (handle-feed! {"type" "send_json" "payload" payload})
                                     (throw (js/Error. "local delegated identity expired or revoked")))
                                   (handle-feed! {"type" "send_json" "payload" payload}))
                      :send-bytes! (fn [bs]
                                     (when (and (not @closed?) (not (w/room-engine-self-delegation-usable? engine (js/Date.now))))
                                       (handle-feed! {"type" "send_binary" "data_b64" (w/bytes->b64 bs)})
                                       (throw (js/Error. "local delegated identity expired or revoked")))
                                     (handle-feed! {"type" "send_binary" "data_b64" (w/bytes->b64 bs)}))
                      :send-msg-to! (fn [target payload]
                                      (when @closed? (throw (ex-info "room closed" {:type :ap2p/closed})))
                                      (try
                                        (dispatch! (w/room-engine-send-json-to! engine (js/Date.now) target payload))
                                        (catch :default e
                                          (flush-pending-cmds! dispatch!)
                                          (let [msg (or (ex-message e) (str e))]
                                            (if (str/starts-with? msg "PEER_NOT_FOUND:")
                                              (throw (ex-info (str "peer not found: " target) {:type :ap2p/peer-not-found :peer-id target}))
                                              (throw e))))))
                      :send-binary-to! (fn [target bs]
                                         (when @closed? (throw (ex-info "room closed" {:type :ap2p/closed})))
                                         (try
                                           (dispatch! (w/room-engine-send-binary-to! engine (js/Date.now) target bs))
                                           (catch :default e
                                             (flush-pending-cmds! dispatch!)
                                             (let [msg (or (ex-message e) (str e))]
                                               (if (str/starts-with? msg "PEER_NOT_FOUND:")
                                                 (throw (ex-info (str "peer not found: " target) {:type :ap2p/peer-not-found :peer-id target}))
                                                 (throw e))))))
                      :peer-public-keys (fn [target]
                                          (if @closed? nil (or (get @peer-keys target) (w/room-engine-peer-public-keys engine target))))
                      :peer-identity (fn [target]
                                       (when-not @closed?
                                         (when-let [fp (get @peer-fps target)]
                                           (when-let [pks (or (get @peer-keys target) (w/room-engine-peer-public-keys engine target))]
                                             {:fingerprint fp :public-keys pks :delegation (w/room-engine-peer-delegation engine target)}))))
                      :peer-transport (fn [target]
                                        (if @closed? nil (w/room-engine-peer-transport engine target)))
                      :wake! (fn []
                               (a/go
                                 (when-not @closed?
                                   (let [was-fatal @fatal-eps
                                         had-fatal-roster? (some #(contains? @endpoint-rosters %) was-fatal)]
                                     (reset! fatal-eps #{})
                                     (doseq [idx was-fatal]
                                       (swap! endpoint-rosters dissoc idx)
                                       (when-let [s (get @open-sockets idx)]
                                         (swap! open-sockets dissoc idx)
                                         (swap! socket-opened-at dissoc idx)
                                         (try ((:close! s)) (catch :default _ nil))))
                                     (when had-fatal-roster?
                                       (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)}))
                                     (let [pf (w/json-str {"t" "ping"})
                                           now (js/Date.now)]
                                       (doseq [[idx s] @open-sockets]
                                         (when-let [opened (get @socket-opened-at idx)]
                                           (when (>= (- now opened) 10000)
                                             (swap! reconnect-attempts assoc idx 0)))
                                         (try ((:send-priority! s) pf true)
                                              (arm-ping-deadline! idx s true)
                                              (catch :default _ (on-ep-close idx s true true)))))
                                     (doseq [idx (range (count resolved-eps))]
                                       (when-not (contains? @open-sockets idx)
                                         (when-let [tm (get @reconnect-timers idx)]
                                           (js/clearTimeout tm)
                                           (swap! reconnect-timers dissoc idx))
                                         (let [ab (get @connecting-aborts idx)]
                                           (swap! connecting-aborts dissoc idx)
                                           (alloc-connect-gen! idx)
                                           (swap! connecting-eps disj idx)
                                           (when ab (try (ab) (catch :default _ nil))))
                                         (swap! reconnect-attempts assoc idx 0)
                                         (attempt-reconnect! idx)))))
                                 true))
                      :send-revocation! (fn [tomb] (handle-feed! {"type" "send_revocation" "tombstone" tomb}))
                      :ingest-revocation! (fn [tomb] (handle-feed! {"type" "ingest_revocation" "tombstone" tomb}))
                      :pin-root! (fn [root-hex]
                                   (when @closed? (throw (js/Error. "room closed")))
                                   (w/room-engine-pin-root! engine root-hex)
                                   (when revocations
                                     (try
                                       (w/revocation-pin-root! revocations root-hex)
                                       (catch :default _ nil))))
                      :revocations-json (fn []
                                          (if @closed?
                                            (if (some? @cached-rev-json)
                                              @cached-rev-json
                                              (throw (js/Error. "room closed")))
                                            (w/room-engine-revocations-json engine)))
                      :peer-delegation (fn [target] (if @closed? nil (w/room-engine-peer-delegation engine target)))
                      :enable-media! (fn [enabled?]
                                       (when @closed? (throw (js/Error. "room closed")))
                                       (dispatch! (w/room-engine-enable-media! engine (js/Date.now) enabled?)))
                      :send-media-signal! (fn [target payload]
                                            (when @closed? (throw (js/Error. "room closed")))
                                            (dispatch! (w/room-engine-send-media-signal! engine (js/Date.now) target (w/json-str payload))))
                      :attach-media-session! (fn []
                                               (when @closed? (throw (js/Error. "room closed")))
                                               (when-not (compare-and-set! media-session-active? false true)
                                                 (throw (js/Error. "a media session is already active on this room"))))
                      :detach-media-session! (fn [] (reset! media-session-active? false))
                      :media-enabled? (fn [] (if @closed? false (w/room-engine-media-enabled? engine)))
                      :rotate-media-epoch! (fn []
                                             (when @closed? (throw (js/Error. "room closed")))
                                             (dispatch! (w/room-engine-rotate-media-epoch! engine (js/Date.now))))
                      :outbound-media-key (fn []
                                            (when @closed? (throw (js/Error. "room closed")))
                                            (w/room-engine-outbound-media-key engine (js/Date.now)))
                      :inbound-media-key (fn [target] (if @closed? nil (w/room-engine-inbound-media-key engine target (js/Date.now))))
                      :peer-media-rtc-policy (fn [target]
                                               (if @closed?
                                                 {:allowed false :relay-only? true}
                                                 (w/room-engine-peer-media-rtc-policy engine target (js/Date.now))))
                      :peer-safety-number (fn [target] (if @closed? nil (w/room-engine-peer-safety-number engine target (js/Date.now))))
                      :media-safety-number (fn [] (if @closed? nil (w/room-engine-media-safety-number engine (js/Date.now))))
                      :trust-direct! (fn [target trusted?] (handle-feed! {"type" "set_peer_direct_trust" "peer_id" target "trusted" (true? trusted?)}))
                      :verified-peers (fn [] (if @closed? [] (w/room-engine-verified engine)))
                      :peer-allow-direct? (fn [target] (if @closed? false (w/room-engine-allow-direct? engine target)))
                      :subscribe! (fn [f]
                                    (swap! listeners conj f)
                                    (fn [] (swap! listeners disj f)))
                      :leave! (fn []
                                (when (compare-and-set! closed? false true)
                                  (when-let [t @tick-timer] (js/clearInterval t))
                                  (when-let [t @ping-timer] (js/clearInterval t))
                                  (doseq [[_ t] @reconnect-timers] (js/clearTimeout t))
                                  (reset! reconnect-timers {})
                                  (doseq [[_ t] @probe-timers] (js/clearTimeout t))
                                  (reset! probe-timers {})
                                  (reset! ping-deadlines {})
                                  (reset! wake-probe-active #{})
                                  (doseq [[_ ab] @connecting-aborts] (try (ab) (catch :default _ nil)))
                                  (reset! connecting-aborts {})
                                  (reset! connecting-eps #{})
                                  (reset! listeners #{})
                                  (doseq [[_ a] @peers] (when-let [f (:close! a)] (try (f) (catch :default _ nil))))
                                  (reset! peers {})
                                  (reset! peer-pc-gens {})
                                  (let [leave-frame (w/json-str {"t" "leave"})]
                                    (doseq [[_ sock] @open-sockets]
                                      (try ((:send-priority! sock) leave-frame) (catch :default _ nil))
                                      (try ((:close! sock)) (catch :default _ nil))))
                                  (reset! open-sockets {})
                                  (reset! endpoint-rosters {})
                                  (try (reset! cached-rev-json (w/room-engine-revocations-json engine))
                                       (catch :default _ nil))
                                  (w/close! engine)
                                  (close! events)))}]
        (let [total (count resolved-eps)
              settled (atom 0)
              last-err (atom nil)
              finished? (atom false)
              settle-timer (atom nil)
              start-timers! (fn []
                              (let [tt (js/setInterval #(when-not @closed?
                                                          (when revocations
                                                            (try
                                                              (let [g (w/revocation-generation revocations)]
                                                                (when (not= g @last-rev-gen)
                                                                  (let [scmds (w/room-engine-sync-from-revocations! engine (js/Date.now) revocations)]
                                                                    (reset! last-rev-gen g)
                                                                    (dispatch! scmds))))
                                                              (catch :default _ nil)))
                                                          (handle-feed! {"type" "timer_tick"})) tick-ms)
                                    pt (js/setInterval #(when-not @closed?
                                                          (let [pf (w/json-str {"t" "ping"})
                                                                now (js/Date.now)]
                                                            (doseq [[idx s] @open-sockets]
                                                              (when-let [opened (get @socket-opened-at idx)]
                                                                (when (>= (- now opened) 10000)
                                                                  (swap! reconnect-attempts assoc idx 0)))
                                                              (try ((:send-priority! s) pf false)
                                                                   (arm-ping-deadline! idx s false)
                                                                   (catch :default _ (on-ep-close idx s true false))))))
                                                       (min 20000 (* 2 eff-ping-timeout-ms)))]
                                (when (and tt (.-unref tt)) (.unref tt))
                                (when (and pt (.-unref pt)) (.unref pt))
                                (reset! tick-timer tt)
                                (reset! ping-timer pt)))
              finish-ok! (fn []
                           (when (compare-and-set! finished? false true)
                             (when-let [st @settle-timer] (js/clearTimeout st))
                             (handle-feed! {"type" "timer_tick"})
                             (emit-joined-status!)
                             (when auto-reconnect?
                               (doseq [idx (range total)]
                                 (when (and (not (contains? @open-sockets idx))
                                            (not (contains? @connecting-eps idx))
                                            (not (contains? @fatal-eps idx)))
                                   (when-let [sr @schedule-reconnect-fn] (sr idx)))))
                             (start-timers!)
                             (put! out {:room room-map})
                             (close! out)))
              finish-err! (fn [msg]
                            (when (compare-and-set! finished? false true)
                              (when-let [st @settle-timer] (js/clearTimeout st))
                              (when (compare-and-set! closed? false true)
                                (doseq [[_ s] @open-sockets]
                                  (try ((:close! s)) (catch :default _ nil)))
                                (reset! open-sockets {})
                                (w/close! engine)
                                (close! events))
                              (put! out {:error (or msg "all room endpoints failed")})
                              (close! out)))
              on-ep-open! (fn [idx gen sock-obj]
                            (swap! pending-initial #(max 0 (dec %)))
                            (when (= (get @connect-gens idx) gen)
                              (swap! connecting-eps disj idx))
                            (swap! settled inc)
                            (if (or @closed? (contains? @fatal-eps idx) (not= (get @connect-gens idx) gen) (contains? @open-sockets idx))
                              (try ((:close! sock-obj)) (catch :default _ nil))
                              (do
                                (reset! (:on-close-fn sock-obj) #(on-ep-close idx sock-obj))
                                (swap! open-sockets assoc idx sock-obj)
                                (swap! socket-opened-at assoc idx (js/Date.now))
                                (try ((:send! sock-obj) (w/json-str {"t" "join" "room" room-id "peer" pid}))
                                                               ((:send-priority! sock-obj) "{\"t\":\"ping\"}" false)
                                     (catch :default _ nil))))
                            (when-not @finished?
                              (cond
                                (= @settled total) (finish-ok!)
                                (and (> total 1) (nil? @settle-timer))
                                (let [st (js/setTimeout finish-ok! multi-connect-settle-ms)]
                                  (when (and st (.-unref st)) (.unref st))
                                  (reset! settle-timer st)))))
              on-ep-fail! (fn [idx gen msg]
                            (swap! pending-initial #(max 0 (dec %)))
                            (if (not= (get @connect-gens idx) gen)
                              nil
                              (do
                                (swap! connecting-eps disj idx)
                                (swap! settled inc)
                                (reset! last-err msg)
                                (if @finished?
                                  (if (and auto-reconnect? (not (contains? @fatal-eps idx)) (not @closed?))
                                    (when-let [sr @schedule-reconnect-fn] (sr idx))
                                    (when (and (empty? @open-sockets) (zero? @pending-initial) (empty? @reconnect-timers) (not @closed?))
                                      (emit-ws-closed-once!)))
                                  (when (= @settled total)
                                    (if (seq @open-sockets)
                                      (finish-ok!)
                                      (finish-err! @last-err)))))))]
          (safe-put! {:type :connection-status :status {:state :connecting}})
          (doseq [[idx ep] (map-indexed vector resolved-eps)]
            (swap! connecting-eps conj idx)
            (open-ep-ws! idx ep (alloc-connect-gen! idx) on-ep-open! on-ep-fail!)))
        out))))))
