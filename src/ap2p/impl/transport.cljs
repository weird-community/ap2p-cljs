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

(defn- format-host-port [net-mod host port]
  (let [bare (strip-brackets host)]
    (if (= 6 (.isIP net-mod bare))
      (str "[" bare "]:" port)
      (str bare ":" port))))

(defn- encode-socks5-addr [net-mod host]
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

(defn make-mailbox [{:keys [base-url endpoints config secret rotation host-header origin-header token proxy revocations poll-timeout-ms]}]
  (let [multi? (> (count endpoints) 1)
        raw-eps (if (seq endpoints)
                  (mapv (fn [ep]
                          {:base-url (str/replace (str (or (:base-url ep) "")) #"/+$" "")
                           :host-header (if multi? (:host-header ep) (or (:host-header ep) host-header))
                           :origin-header (or (:origin-header ep) origin-header)
                           :proxy (or (:proxy ep) proxy)
                           :token (if multi? (:token ep) (or (:token ep) token))})
                        endpoints)
                  (when base-url
                    [{:base-url (str/replace (str base-url) #"/+$" "")
                      :host-header host-header
                      :origin-header origin-header
                      :proxy proxy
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
        (when (and (not (node?)) (or (:proxy ep) (:host-header ep) (:origin-header ep)))
          (throw (ex-info "proxy, host-header, and origin-header require Node.js runtime" {:error :unsupported})))))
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
                                  :id (str idx ":" (:base-url ep))
                                  :token (atom tok)
                                  :page-limit (atom mbx-default-page-limit)
                                  :token-expires-ms (atom (if (and (string? tok) (not (str/blank? tok))) js/Infinity 0)))))
                       raw-eps))
      :engine (w/make-mailbox-engine config secret (or rotation {:mode :daily-utc :lookback-days 7}))})))

(defn- mbx-ensure-token [ep]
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
    out))

(defn- mbx-deposit-inner [mbx-h inner-json]
  (let [mbx (mbx-state mbx-h)
        out (chan 1)
        now-s (js/Math.floor (/ (js/Date.now) 1000))]
    (a/go
      (try
        (let [dep (w/mbx-build-deposit (:engine mbx) now-s inner-json)
              chs (mapv (fn [ep]
                          (a/go
                            (let [tr (a/<! (mbx-ensure-token ep))]
                              (if (:error tr)
                                {:error (:error tr)}
                                (let [hdrs (cond-> {"Authorization" (str "Bearer " (:token tr))}
                                             (:host-header ep) (assoc "Host" (:host-header ep))
                                             (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                      url (str (:base-url ep) "/mailbox/v1/rooms/" (pct-encode (:mailbox-room-id dep)) "/messages")
                                      r (a/<! (http-request! "POST" url hdrs (:blob dep) (:proxy ep) max-http-bytes (mbx-deposit-timeout-ms (count (:blob dep)))))]
                                  (if (or (:error r) (not (#{200 201} (:status r))))
                                    {:error (or (:error r) (str "deposit status " (:status r)))}
                                    (let [parsed (try (w/parse-json-raw (w/vec->utf8 (:body r))) (catch :default _ {}))]
                                      {:seq (get parsed "seq" "0")})))))))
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

(defn mbx-poll! [mbx-h]
  (let [mbx (mbx-state mbx-h)
        out (chan 1)
        now-s (js/Math.floor (/ (js/Date.now) 1000))
        eps (:endpoints mbx)]
    (a/go
      (let [acc-atom (atom [])
            first-err (atom nil)
            healthy (atom 0)]
        (try
          ;; Snapshot targets first, then fetch all endpoints concurrently.
          (let [jobs (mapv (fn [ep]
                             (let [targets (w/mbx-poll-targets-for (:engine mbx) (:id ep) now-s)]
                               (a/go
                                 (let [tr (a/<! (mbx-ensure-token ep))]
                                   (if (:error tr)
                                     {:ep-id (:id ep) :batches [] :ok? false :err (:error tr)}
                                     (let [tok (:token tr)
                                           batches (atom [])
                                           ep-ok? (atom true)
                                           ep-err (atom nil)]
                                       (loop [ts targets]
                                         (when-let [t (first ts)]
                                           (let [hdrs (cond-> {"Authorization" (str "Bearer " tok)}
                                                        (:host-header ep) (assoc "Host" (:host-header ep))
                                                        (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                                                 res (a/<! (a/go
                                                             (loop [cursor (:after-seq t)
                                                                    oldest nil
                                                                    acc []
                                                                    bucket-bytes 0
                                                                    pages 0]
                                                               (let [lim (max mbx-slow-page-limit @(:page-limit ep))
                                                                     url (str (:base-url ep) "/mailbox/v1/rooms/" (pct-encode (:mailbox-room-id t))
                                                                              "/messages?after=" (pct-encode cursor) "&limit=" lim)
                                                                     r (a/<! (http-request! "GET" url hdrs nil (:proxy ep) max-http-bytes (:poll-timeout-ms mbx)))]
                                                                 (cond
                                                                   (and (> lim mbx-slow-page-limit)
                                                                        (or (#{408 504} (:status r))
                                                                            (timeout-error? (:error r))))
                                                                   (do (reset! (:page-limit ep) mbx-slow-page-limit)
                                                                       (recur cursor oldest acc bucket-bytes pages))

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
                                                                           (recur max-s next-oldest next-acc next-bytes pages')
                                                                           {:ok? true :oldest-seq next-oldest :items next-acc})))))))))]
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
                                       {:ep-id (:id ep) :batches @batches :ok? @ep-ok? :err @ep-err}))))))
                           eps)]
            (doseq [ch jobs]
              (let [{:keys [ep-id batches ok? err]} (a/<! ch)]
                (doseq [{:keys [bucket oldest-seq items]} batches]
                  (try
                    (let [decoded (w/mbx-ingest-polled-for (:engine mbx) ep-id bucket oldest-seq items)]
                      (when-let [rev (:revocations mbx)]
                        (doseq [m decoded]
                          (when (and (map? m) (= "revoke" (get m "kind")) (get m "tombstone"))
                            (try (w/revocation-ingest-tracked! rev (:config mbx) (get m "tombstone"))
                                 (catch :default _ nil)))))
                      (swap! acc-atom into decoded))
                    (catch :default e
                      (when (nil? @first-err) (reset! first-err (ex-message e))))))
                (when (and err (nil? @first-err)) (reset! first-err err))
                (when ok? (swap! healthy inc)))))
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

(defn mbx-close! [mbx-h]
  (let [mbx (mbx-state mbx-h)]
    (doseq [ep (:endpoints mbx)]
      (reset! (:token ep) nil)
      (reset! (:token-expires-ms ep) 0))
    (w/close! (:engine mbx))))

;; ---------------------------------------------------------------------------
;; Live Room over WebSocket + injectable RTC factory
;; ---------------------------------------------------------------------------

(defn- normalize-cmd-event [cmd]
  (case (:type cmd)
    :emit-peer-verified {:type :peer-verified
                         :peer-id (:peer-id cmd)
                         :identity (:identity cmd)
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
;; in arrival order up to max-state, and never grows unboundedly if :events is unread.
(deftype RoomEventBuffer [^:mutable q ^:mutable data-cnt ^:mutable state-cnt ^:mutable dropped-cnt max-data max-state]
  ap/UnblockingBuffer
  ap/Buffer
  (full? [_] false)
  (remove! [_]
    (cond
      (pos? dropped-cnt)
      (let [c dropped-cnt]
        (set! dropped-cnt 0)
        {:type :events-dropped :count c})
      (seq q)
      (let [ev (peek q)]
        (set! q (pop q))
        (if (data-event? ev)
          (set! data-cnt (dec data-cnt))
          (set! state-cnt (dec state-cnt)))
        ev)
      :else nil))
  (add!* [this ev]
    (if (data-event? ev)
      (if (and (< data-cnt max-data) (< (count q) (+ max-data max-state)))
        (do
          (set! q (conj q ev))
          (set! data-cnt (inc data-cnt)))
        (set! dropped-cnt (inc dropped-cnt)))
      (do
        (while (and (or (>= state-cnt max-state) (>= (count q) (+ max-data max-state)))
                    (seq q))
          (let [old (peek q)]
            (set! q (pop q))
            (if (data-event? old)
              (set! data-cnt (dec data-cnt))
              (set! state-cnt (dec state-cnt)))
            (set! dropped-cnt (inc dropped-cnt))))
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

(defn join-room [{:keys [ws-url endpoints config secret peer-id identity ip-privacy has-turn? limits cover-traffic host-header origin-header proxy allow-proxy-with-rtc? rtc-factory allows-direct? revocations pinned-roots]}]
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
                events (chan (RoomEventBuffer. (.-EMPTY cljs.core/PersistentQueue) 0 0 0 512 max-state-events))
            closed? (atom false)
            ws-closed-emitted? (atom false)
            listeners (atom #{})
            safe-put! (fn [ev]
                        (when (some? ev)
                          (doseq [f @listeners]
                            (try (f ev) (catch :default _ nil)))
                          (when-not @closed?
                            (try (put! events ev) (catch :default _ nil)))))
            emit-ws-closed-once! (fn []
                                   (when (and (not @closed?) (compare-and-set! ws-closed-emitted? false true))
                                     (safe-put! {:type :ws-closed})))
            open-sockets (atom {})
            endpoint-rosters (atom {})
            pending-initial (atom (count resolved-eps))
            peers (atom {})
            feed! (atom nil)
            send-signal! (fn [_to frame-str]
                           (doseq [[_ sock] @open-sockets]
                             (try ((:send! sock) frame-str) (catch :default _ nil))))
            dispatch! (fn [cmds]
                        (let [promote (atom [])]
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
                                        adapter (rtc-factory {:peer-id remote
                                                              :channel-label (:channel-label cmd)
                                                              :relay-only? (boolean (:relay-only cmd))
                                                              :ice-restart? (boolean (:ice-restart cmd))})]
                                    (when-let [reg (:register! adapter)]
                                      (reg {:on-local-offer (fn [sdp] (@feed! {"type" "local_offer" "peer_id" remote "sdp" sdp}))
                                            :on-local-answer (fn [sdp] (@feed! {"type" "local_answer" "peer_id" remote "sdp" sdp}))
                                            :on-local-ice (fn [c] (@feed! {"type" "local_ice_candidate" "peer_id" remote
                                                                           "candidate" (:candidate c) "sdp_mid" (:sdp-mid c)
                                                                           "sdp_mline_index" (:sdp-mline-index c)}))
                                            :on-dc-open (fn [] (@feed! {"type" "dc_open" "peer_id" remote}))
                                            :on-dc-closed (fn [] (@feed! {"type" "dc_closed" "peer_id" remote}))
                                            :on-dc-text (fn [txt] (@feed! {"type" "dc_text" "from" remote "text" txt}))
                                            :on-dc-binary (fn [bs] (@feed! {"type" "dc_binary" "from" remote "data_b64" (w/bytes->b64 bs)}))}))
                                    (swap! peers assoc remote adapter)))
                                :create-offer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:create-offer! a)] (f)))
                                :create-answer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:create-answer! a)] (f (:remote-sdp cmd))))
                                :set-remote-answer (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:set-remote-answer! a)] (f (:remote-sdp cmd))))
                                :add-ice-candidate (when-let [a (get @peers (:peer-id cmd))] (when-let [f (:add-ice-candidate! a)] (f (when (:candidate cmd) {:candidate (:candidate cmd) :sdp-mid (:sdp-mid cmd) :sdp-mline-index (:sdp-mline-index cmd)}))))
                                :close-peer-connection (when-let [a (get @peers (:peer-id cmd))]
                                                         (swap! peers dissoc (:peer-id cmd))
                                                         (when-let [f (:close! a)] (f)))
                                :emit-peer-verified (do
                                                      (when (and revocations (:identity cmd))
                                                        (try
                                                          (w/room-engine-export-revocations! engine revocations)
                                                          (catch :default _ nil)))
                                                      (safe-put! (normalize-cmd-event cmd))
                                                      (when allows-direct?
                                                        (let [ok? (try (true? (allows-direct? (:peer-id cmd) (:identity cmd)))
                                                                       (catch :default _ false))]
                                                          (when ok? (swap! promote conj (:peer-id cmd))))))
                                :emit-identity-revoked (do
                                                         (when revocations
                                                           (try
                                                             (w/room-engine-export-revocations! engine revocations)
                                                             (catch :default _ nil)))
                                                         (safe-put! (normalize-cmd-event cmd)))
                                (safe-put! (normalize-cmd-event cmd)))
                              (catch :default _ nil)))
                          (doseq [target @promote]
                            (@feed! {"type" "set_peer_direct_trust" "peer_id" target "trusted" true}))))
            handle-feed! (fn [input]
                           (when-not @closed?
                             (dispatch! (w/room-engine-handle! engine (js/Date.now) input))))
            _ (reset! feed! handle-feed!)
            on-msg (fn [idx raw-text]
                     (when-not @closed?
                       (try
                         (when-let [msg (w/parse-json-raw raw-text)]
                           (when (map? msg)
                             (case (get msg "t")
                               "peers" (let [raw-peers (get msg "peers")]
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
                               nil)))
                         (catch :default _ nil))))
            on-ep-close (fn [idx]
                          (when-not @closed?
                            (swap! open-sockets dissoc idx)
                            (when (contains? @endpoint-rosters idx)
                              (swap! endpoint-rosters dissoc idx)
                              (handle-feed! {"type" "roster_update" "peers" (union-endpoint-rosters @endpoint-rosters pid)}))
                            (when (and (empty? @open-sockets) (zero? @pending-initial))
                              (emit-ws-closed-once!))))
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
                                  (reset! listeners #{})
                                  (doseq [[_ a] @peers] (when-let [f (:close! a)] (try (f) (catch :default _ nil))))
                                  (reset! peers {})
                                  (let [leave-frame (w/json-str {"t" "leave"})]
                                    (doseq [[_ sock] @open-sockets]
                                      (try ((:send! sock) leave-frame) (catch :default _ nil))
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
                                                          (let [pf (w/json-str {"t" "ping"})]
                                                            (doseq [[_ s] @open-sockets]
                                                              (try ((:send! s) pf) (catch :default _ nil)))))
                                                       20000)]
                                (when (and tt (.-unref tt)) (.unref tt))
                                (when (and pt (.-unref pt)) (.unref pt))
                                (reset! tick-timer tt)
                                (reset! ping-timer pt)))
              finish-ok! (fn []
                           (when (compare-and-set! finished? false true)
                             (when-let [st @settle-timer] (js/clearTimeout st))
                             (handle-feed! {"type" "timer_tick"})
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
              on-ep-open! (fn [idx sock-obj]
                            (swap! pending-initial #(max 0 (dec %)))
                            (swap! settled inc)
                            (if @closed?
                              (try ((:close! sock-obj)) (catch :default _ nil))
                              (do
                                (swap! open-sockets assoc idx sock-obj)
                                (try ((:send! sock-obj) (w/json-str {"t" "join" "room" room-id "peer" pid}))
                                     (catch :default _ nil))))
                            (when-not @finished?
                              (cond
                                (= @settled total) (finish-ok!)
                                (and (> total 1) (nil? @settle-timer))
                                (let [st (js/setTimeout finish-ok! multi-connect-settle-ms)]
                                  (when (and st (.-unref st)) (.unref st))
                                  (reset! settle-timer st)))))
              on-ep-fail! (fn [_idx msg]
                            (swap! pending-initial #(max 0 (dec %)))
                            (swap! settled inc)
                            (reset! last-err msg)
                            (if @finished?
                              (when (and (empty? @open-sockets) (zero? @pending-initial) (not @closed?))
                                (emit-ws-closed-once!))
                              (when (= @settled total)
                                (if (seq @open-sockets)
                                  (finish-ok!)
                                  (finish-err! @last-err)))))]
          (doseq [[idx ep] (map-indexed vector resolved-eps)]
            (if (node?)
              (let [WS (js/require "ws")
                    ep-url (:ws-url ep)
                    hdrs (cond-> {}
                           (:host-header ep) (assoc "Host" (:host-header ep))
                           (:origin-header ep) (assoc "Origin" (:origin-header ep)))
                    u (parse-url ep-url)
                    connect-ws (fn [sock]
                                 (if @closed?
                                   (when sock (try (.destroy sock) (catch :default _ nil)))
                                   (let [opts (clj->js (cond-> {:headers hdrs
                                                                :maxPayload 1048576
                                                                :handshakeTimeout io-timeout-ms}
                                                         sock (assoc :createConnection (fn [] sock))))
                                         ^js ws (WS. ep-url opts)
                                         sock-obj {:send! (fn [d] (.send ws d))
                                                   :close! (fn [] (.close ws))}
                                         opened? (atom false)]
                                     (.on ws "error" (fn [e]
                                                       (when-not @opened?
                                                         (on-ep-fail! idx (or (.-message e) (str e))))))
                                     (.once ws "open" (fn []
                                                        (reset! opened? true)
                                                        (.on ws "message" (fn [data] (on-msg idx (if (string? data) data (.toString data "utf8")))))
                                                        (.on ws "close" (fn [] (on-ep-close idx)))
                                                        (on-ep-open! idx sock-obj))))))]
                (if (:proxy ep)
                  (-> (open-proxied-socket (:hostname u) (:port u) (:tls? u) (:proxy ep))
                      (.then connect-ws)
                      (.catch (fn [e] (on-ep-fail! idx (or (.-message e) (str e))))))
                  (try
                    (connect-ws nil)
                    (catch :default e
                      (on-ep-fail! idx (or (.-message e) (str e)))))))
              (try
                (let [^js ws (js/WebSocket. (:ws-url ep))
                      sock-obj {:send! (fn [d] (.send ws d))
                                :close! (fn [] (.close ws))}
                      opened? (atom false)]
                  (set! (.-onerror ws) (fn [e]
                                         (when-not @opened?
                                           (on-ep-fail! idx (str e)))))
                  (set! (.-onopen ws) (fn []
                                        (reset! opened? true)
                                        (set! (.-onmessage ws) (fn [ev] (when (string? (.-data ev)) (on-msg idx (.-data ev)))))
                                        (set! (.-onclose ws) (fn [] (on-ep-close idx)))
                                        (on-ep-open! idx sock-obj))))
                (catch :default e
                  (on-ep-fail! idx (or (.-message e) (str e))))))))
        out))))))
