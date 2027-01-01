(ns ap2p.impl.pins
  "Internal implementation of encrypted IPFS CIDv1/CARv1 PinClient, CRDT
   pin-blob-store adapter, and resumable AP2F v1 live DataChannel streaming."
  (:require [clojure.core.async :as a :refer [chan put! close!]]
            [clojure.string :as str]
            [ap2p.impl.transport :as tr]
            [ap2p.impl.wasm :as w]))

(def ^:const default-chunk-size 65536)
(def ^:const min-chunk-size 4096)
(def ^:const max-chunk-size 1048576)
(def ^:const default-max-car-bytes 67108864)
(def ^:const max-blob-bytes 268435456)
(def ^:const max-blob-chunks 16384)
(def ^:const max-block-response-bytes 1052672)
(def ^:const default-max-stream-bytes 67108864)
(def ^:const default-window-chunks 8)
(def ^:const default-max-concurrent 8)
(def ^:const default-chunked-concurrency 4)
(def ^:const pin-meta-timeout-ms 30000)
(def ^:const pin-min-transfer-timeout-ms 30000)
(def ^:const pin-call-headroom-ms 15000)
(def ^:const pin-min-bytes-per-sec 65536)
(def ^:const pin-block-min-bytes-per-sec 1024)

(defn pin-transfer-timeout-ms
  "Scales CAR HTTP transfer deadlines to max(30s, ceil(bytes / 65536) * 1s) + 15s."
  [n-bytes]
  (let [n (if (and (number? n-bytes) (pos? n-bytes)) n-bytes 0)]
    (+ (max pin-min-transfer-timeout-ms
            (* 1000 (js/Math.ceil (/ n pin-min-bytes-per-sec))))
       pin-call-headroom-ms)))

(defn pin-block-timeout-ms
  "Scales single-block and manifest deadlines to max(30s, ceil(bytes / 1024) * 1s) + 15s."
  [n-bytes]
  (let [n (if (and (number? n-bytes) (pos? n-bytes)) n-bytes 0)]
    (+ (max pin-min-transfer-timeout-ms
            (* 1000 (js/Math.ceil (/ n pin-block-min-bytes-per-sec))))
       pin-call-headroom-ms)))

(defn- estimated-car-bytes [sz cs]
  (let [eff-cs (max min-chunk-size (or cs default-chunk-size))
        n (if (zero? sz) 1 (js/Math.ceil (/ sz eff-cs)))]
    (+ sz (* n 128) 256)))

(defn- ct-eq-32? [a b]
  (if (or (not= 32 (count a)) (not= 32 (count b)))
    false
    (zero? (loop [i 0 diff 0]
             (if (< i 32)
               (recur (inc i) (bit-or diff (bit-xor (nth a i) (nth b i))))
               diff)))))

(defn- ap2b-sha256 [bytes]
  ;; raw CIDv1 = [0x01 0x55 0x12 0x20 <32-byte sha256>]
  (subvec (vec (w/cidv1-raw-from-bytes bytes)) 4 36))

(defn- ap2b-merkle-root [enc-chunks]
  (if (empty? enc-chunks)
    (ap2b-sha256 (w/u8->vec (.encode (js/TextEncoder.) "ap2b-v1-empty")))
    (loop [level (mapv (fn [ct] (ap2b-sha256 (into [0] ct))) enc-chunks)]
      (if (<= (count level) 1)
        (first level)
        (recur (vec (loop [i 0 acc []]
                      (cond
                        (>= i (count level)) acc
                        (< (inc i) (count level))
                        (recur (+ i 2) (conj acc (ap2b-sha256 (into (into [1] (nth level i)) (nth level (inc i))))))
                        :else (recur (inc i) (conj acc (nth level i)))))))))))

(defn- parse-pin-err [op status body-vec]
  (let [parsed (try (w/parse-json-raw (w/vec->utf8 body-vec)) (catch :default _ nil))
        code (when (map? parsed) (get parsed "error"))
        missing (when (and (map? parsed) (sequential? (get parsed "missing")))
                  (vec (filter string? (get parsed "missing"))))]
    {:error (if (string? code) (str op " returned status " status " (" code ")") (str op " returned status " status))
     :status status
     :code (when (string? code) code)
     :missing (or missing [])}))

(defn- transport-pin-err? [r]
  (when (and (:error r) (nil? (:status r)))
    (let [m (str/lower-case (str (:error r)))]
      (and (not (re-find #"redirect|exceeded|size limit|digest|merkle" m))
           (boolean (re-find #"timed?\s*out|timeout|abort|failed to fetch|load failed|networkerror|fetch failed|socket hang up|network|econn|epipe|eof|reset|closed" m))))))

(defn- car-fallback-err? [r]
  (cond
    (contains? #{408 413 502 503 504} (:status r)) true
    (transport-pin-err? r) true
    :else false))

(defn- transient-pin-err? [r]
  (or (contains? #{408 429 500 502 503 504} (:status r))
      (transport-pin-err? r)))

(defn- pin-backoff-ms [status attempt]
  (let [secs (if (= 429 status)
               (min 32 (bit-shift-left 1 (min 5 attempt)))
               (min 4 (bit-shift-left 1 (min 2 attempt))))]
    (* 1000 secs)))

(defn- invalidate-token! [ep used]
  (if (not (js/Number.isFinite @(:expires-ms ep)))
    false
    (do
      (when (= @(:token ep) used)
        (reset! (:token ep) nil)
        (reset! (:expires-ms ep) 0))
      true)))

(defn- build-canonical-manifest [cs total-size root-b64u chunk-cids]
  (let [expected (w/canonical-manifest-cid cs total-size root-b64u chunk-cids)
        json-str (str "{\"v\":1,\"chunk_size\":" cs
                      ",\"size\":" total-size
                      ",\"merkle_root\":\"" root-b64u
                      "\",\"chunks\":[" (str/join "," (map #(str "\"" % "\"") chunk-cids)) "]}")
        bytes (w/u8->vec (.encode (js/TextEncoder.) json-str))
        actual (w/cidv1-to-base32 (w/cidv1-raw-from-bytes bytes))]
    (when (not= actual expected)
      (throw (ex-info "manifest canonical CID mismatch" {:error :bad-manifest})))
    {:bytes bytes :cid actual}))

(def ^:private text-encoder (js/TextEncoder.))
(def ^:private text-decoder (js/TextDecoder. "utf-8" #js {:fatal true}))

(defn- random-bytes [n]
  (let [u8 (js/Uint8Array. n)]
    (.getRandomValues js/crypto u8)
    (w/u8->vec u8)))

(defn- bytes->u8url [xs]
  (let [^js u8 (w/vec->u8 xs)]
    (if (exists? js/Buffer)
      (.toString (js/Buffer.from u8) "base64url")
      (let [s (loop [i 0 acc ""]
                (if (< i (.-length u8))
                  (recur (inc i) (str acc (js/String.fromCharCode (aget u8 i))))
                  acc))]
        (-> (js/btoa s)
            (str/replace "+" "-")
            (str/replace "/" "_")
            (str/replace #"=+$" ""))))))

(defn- b64url->vec [s]
  (w/b64url->vec s))

(defn- u32be-bytes [n]
  [(bit-and (unsigned-bit-shift-right n 24) 0xff)
   (bit-and (unsigned-bit-shift-right n 16) 0xff)
   (bit-and (unsigned-bit-shift-right n 8) 0xff)
   (bit-and n 0xff)])

(defn- read-u32be [v off]
  (unsigned-bit-shift-right
   (bit-or (bit-shift-left (nth v off) 24)
           (bit-shift-left (nth v (+ off 1)) 16)
           (bit-shift-left (nth v (+ off 2)) 8)
           (nth v (+ off 3)))
   0))

(defn- onion-url? [raw]
  (try
    (let [h (-> (js/URL. raw) .-hostname (str/replace #"\.$" "") str/lower-case)]
      (str/ends-with? h ".onion"))
    (catch :default _
      (str/includes? (str/lower-case (str raw)) ".onion"))))

(defn make-pin-client
  [{:keys [base-url endpoints host-header origin-header token proxy allow-wire-url?]
    :or {allow-wire-url? false}}]
  (let [multi? (> (count endpoints) 1)
        resolved (cond
                   (seq endpoints)
                   (mapv (fn [ep]
                           {:base-url (:base-url ep)
                            :host-header (if multi? (:host-header ep) (or (:host-header ep) host-header))
                            :origin-header (or (:origin-header ep) origin-header)
                            :token (if multi? (:token ep) (or (:token ep) token))
                            :proxy (or (:proxy ep) proxy)})
                         endpoints)
                   base-url
                   [{:base-url base-url
                     :host-header host-header
                     :origin-header origin-header
                     :token token
                     :proxy proxy}]
                   :else [])]
    (when (empty? resolved)
      (throw (ex-info "at least one pin endpoint is required" {:error :bad-config})))
    (let [any-proxy? (boolean (some :proxy resolved))]
      (doseq [ep resolved]
        (when (str/blank? (:base-url ep))
          (throw (ex-info "pin endpoint :base-url must not be empty" {:error :bad-config})))
        (when-not (w/validate-blob-url (:base-url ep))
          (throw (ex-info "pin endpoint :base-url must be https:// (or http:// for .onion or loopback) without userinfo" {:error :bad-config})))
        (when (and (onion-url? (:base-url ep)) (nil? (:proxy ep)))
          (throw (ex-info ".onion pin endpoint requires a proxy" {:error :onion-without-proxy})))
        (when (and any-proxy? (nil? (:proxy ep)))
          (throw (ex-info "cannot mix proxied and direct pin endpoints" {:error :mixed-proxy})))))
    {:endpoints (mapv (fn [ep]
                        {:base-url (str/replace (:base-url ep) #"/+$" "")
                         :host-header (:host-header ep)
                         :origin-header (:origin-header ep)
                         :proxy (:proxy ep)
                         :token (atom (:token ep))
                         :expires-ms (atom (if (and (:token ep) (not (str/blank? (:token ep))))
                                             js/Number.POSITIVE_INFINITY
                                             0))})
                      resolved)
     :allow-wire-url? (boolean allow-wire-url?)}))

(defn- ep-headers [ep extra]
  (cond-> (merge {} extra)
    (:host-header ep) (assoc "Host" (:host-header ep))
    (:origin-header ep) (assoc "Origin" (:origin-header ep))))

(defn- ensure-token! [ep]
  (a/go
    (let [tok @(:token ep)
          exp @(:expires-ms ep)]
      (if (and tok (not (str/blank? tok)) (< (+ (js/Date.now) 30000) exp))
        {:token tok}
        (let [r (a/<! (tr/http-request! "GET" (str (:base-url ep) "/pin-credentials")
                                        (ep-headers ep {}) nil (:proxy ep) 65536 pin-meta-timeout-ms))]
          (cond
            (:error r) r
            (not= 200 (:status r)) {:error (str "pin-credentials returned status " (:status r))}
            :else (try
                    (let [m (js->clj (.parse js/JSON (.decode text-decoder (w/vec->u8 (:body r)))))
                          t (get m "token")
                          ttl (get m "ttl")]
                      (if (and (string? t) (not (str/blank? t)))
                        (let [ttl-s (if (and (number? ttl) (pos? ttl)) ttl 3600)]
                          (reset! (:token ep) t)
                          (reset! (:expires-ms ep) (+ (js/Date.now) (* ttl-s 1000)))
                          {:token t})
                        {:error "pin-credentials returned empty token"}))
                    (catch :default e
                      {:error (or (.-message e) (str e))}))))))))

(defn- prepare-chunked [plaintext key cs]
  (let [pt (vec plaintext)
        total-size (count pt)
        cnt (if (zero? total-size) 1 (js/Math.ceil (/ total-size cs)))
        chunks (mapv (fn [i]
                       (let [sl (if (zero? total-size)
                                  []
                                  (subvec pt (* i cs) (min total-size (* (inc i) cs))))
                             ct (vec (w/encrypt-blob-chunk key cs total-size i (= (inc i) cnt) sl))
                             cid (w/cidv1-to-base32 (w/cidv1-raw-from-bytes ct))]
                         {:cid cid :data ct}))
                     (range cnt))
        root-b64u (bytes->u8url (ap2b-merkle-root (mapv :data chunks)))
        {:keys [bytes cid]} (build-canonical-manifest cs total-size root-b64u (mapv :cid chunks))]
    {:descriptor {"v" 1 "cid" cid "key" key "size" total-size "merkle_root" root-b64u "chunk_size" cs}
     :manifest-bytes bytes
     :chunks chunks}))

(defn- has-block-on! [ep cid-str]
  (a/go
    (let [tr (a/<! (ensure-token! ep))]
      (if (:error tr)
        false
        (let [hdrs (ep-headers ep {"Authorization" (str "Bearer " (:token tr))})
              r (a/<! (tr/http-request! "HEAD" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                        hdrs nil (:proxy ep) 4096 pin-meta-timeout-ms))]
          (and (not (:error r)) (= 200 (:status r))))))))

(defn- put-block-on! [ep cid-str data]
  (a/go
    (loop [attempt 0 refreshed? false]
      (let [tr (a/<! (ensure-token! ep))]
        (if (:error tr)
          tr
          (let [tok (:token tr)
                hdrs (ep-headers ep {"Authorization" (str "Bearer " tok)
                                     "Content-Type" "application/octet-stream"})
                r (a/<! (tr/http-request! "PUT" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                          hdrs data (:proxy ep) 65536 (pin-block-timeout-ms (count data))))]
            (cond
              (and (not (:error r)) (#{200 201} (:status r))) {:ok true}
              (and (not (:error r)) (= 401 (:status r)) (not refreshed?) (invalidate-token! ep tok))
              (recur attempt true)
              (and (not (:error r)) (= 429 (:status r)) (< attempt 6))
              (do (a/<! (a/timeout (pin-backoff-ms 429 attempt)))
                  (recur (inc attempt) refreshed?))
              (and (transient-pin-err? r) (< attempt 2))
              (do (a/<! (a/timeout (pin-backoff-ms (:status r) attempt)))
                  (recur (inc attempt) refreshed?))
              (:error r) r
              :else (parse-pin-err "PUT /pins/v1/blocks" (:status r) (:body r)))))))))

(defn- commit-manifest-on! [ep root-cid manifest-bytes]
  (a/go
    (loop [attempt 0 refreshed? false]
      (let [tr (a/<! (ensure-token! ep))]
        (if (:error tr)
          tr
          (let [tok (:token tr)
                hdrs (ep-headers ep {"Authorization" (str "Bearer " tok)
                                     "Content-Type" "application/octet-stream"})
                r (a/<! (tr/http-request! "POST" (str (:base-url ep) "/pins/v1/pins/" root-cid)
                                          hdrs manifest-bytes (:proxy ep) 262144 (pin-block-timeout-ms (count manifest-bytes))))]
            (cond
              (and (not (:error r)) (#{200 201} (:status r))) {:ok true}
              (and (not (:error r)) (= 401 (:status r)) (not refreshed?) (invalidate-token! ep tok))
              (recur attempt true)
              (and (not (:error r)) (= 429 (:status r)) (< attempt 6))
              (do (a/<! (a/timeout (pin-backoff-ms 429 attempt)))
                  (recur (inc attempt) refreshed?))
              (:error r) r
              :else (parse-pin-err "POST /pins/v1/pins" (:status r) (:body r)))))))))

(defn- upload-chunked-to! [ep root-cid manifest-bytes chunks concurrency probe-first?]
  (a/go
    (let [unique (loop [cs chunks seen #{} acc []]
                   (if-let [c (first cs)]
                     (if (contains? seen (:cid c))
                       (recur (rest cs) seen acc)
                       (recur (rest cs) (conj seen (:cid c)) (conj acc c)))
                     acc))
          conc (min 8 (max 1 concurrency))]
      (loop [repair 0 confirmed #{}]
        (let [todo (vec (remove #(contains? confirmed (:cid %)) unique))
              do-probe? (or probe-first? (pos? repair))
              [confirmed' err]
              (loop [off 0 conf confirmed]
                (if (>= off (count todo))
                  [conf nil]
                  (let [batch (subvec todo off (min (count todo) (+ off conc)))
                        chs (mapv (fn [{:keys [cid data]}]
                                    (a/go
                                      (if (and do-probe? (a/<! (has-block-on! ep cid)))
                                        {:cid cid}
                                        (let [r (a/<! (put-block-on! ep cid data))]
                                          (if (:error r) r {:cid cid})))))
                                  batch)
                        [next-conf batch-err]
                        (loop [cs chs cset conf berr nil]
                          (if-let [ch (first cs)]
                            (let [res (a/<! ch)]
                              (if (:error res)
                                (recur (rest cs) cset (or berr res))
                                (recur (rest cs) (conj cset (:cid res)) berr)))
                            [cset berr]))]
                    (if batch-err
                      [next-conf batch-err]
                      (recur (+ off conc) next-conf)))))]
          (if err
            err
            (let [cr (a/<! (commit-manifest-on! ep root-cid manifest-bytes))]
              (cond
                (:ok cr) {:ok true}
                (and (zero? repair) (= 400 (:status cr)) (= "missing_blocks" (:code cr)))
                (recur 1 (if (seq (:missing cr))
                           (reduce disj confirmed' (:missing cr))
                           #{}))
                :else cr))))))))

(defn commit-manifest! [client root-cid manifest-bytes]
  (a/go
    (try
      (let [expected (w/cidv1-from-base32 root-cid)]
        (if-not (w/cidv1-verify-bytes expected manifest-bytes)
          {:error "manifest bytes do not match root-cid"}
          (loop [eps (:endpoints client) ok 0 last-err nil]
            (if (empty? eps)
              (if (pos? ok) {:ok true} (or last-err {:error "commit-manifest! failed"}))
              (let [r (a/<! (commit-manifest-on! (first eps) root-cid manifest-bytes))]
                (if (:ok r)
                  (recur (rest eps) (inc ok) last-err)
                  (recur (rest eps) ok r)))))))
      (catch :default e {:error (or (.-message e) (str e))}))))

(defn put-blob-with-options!
  "Uploads an encrypted blob.
   If `:key` is supplied, it is for resuming the exact same plaintext only;
   reusing a key across distinct plaintexts breaks ChaCha20-Poly1305 nonce uniqueness."
  [client plaintext {:keys [chunk-size transfer-mode concurrency key]
                     :or {chunk-size default-chunk-size transfer-mode :auto concurrency default-chunked-concurrency}}]
  (a/go
    (try
      (let [pt-len (count plaintext)
            chunk-cnt (if (and (js/Number.isInteger chunk-size) (pos? chunk-size))
                        (if (zero? pt-len) 1 (js/Math.ceil (/ pt-len chunk-size)))
                        0)]
        (cond
          (> pt-len max-blob-bytes) {:error "blob exceeds 256 MiB limit"}
          (or (not (js/Number.isInteger chunk-size)) (not (<= min-chunk-size chunk-size max-chunk-size)))
          {:error "chunk-size must be an integer between 4096 and 1048576"}
          (> chunk-cnt max-blob-chunks)
          {:error "blob exceeds maximum chunk count (16384); increase chunk-size"}
          :else
          (let [trimmed-key (when (string? key) (str/trim key))
                caller-key? (boolean (and trimmed-key (not (str/blank? trimmed-key))))
                k (if caller-key? trimmed-key (w/generate-blob-key))
                est-car (estimated-car-bytes pt-len chunk-size)
                try-car? (or (= transfer-mode :car) (and (= transfer-mode :auto) (<= est-car default-max-car-bytes)))
                car-pack (when try-car?
                           (let [p (w/pack-encrypted-blob-to-car plaintext k chunk-size)]
                             (cond
                               (<= (count (:car-bytes p)) default-max-car-bytes) p
                               (= transfer-mode :car) {:error "CAR exceeds 64 MiB limit"}
                               :else nil)))]
            (if (:error car-pack)
              car-pack
              (let [prepared-atom (atom nil)]
                (loop [eps (:endpoints client) ok 0 last-err nil]
                  (if (empty? eps)
                    (if (pos? ok)
                      {:descriptor (or (:descriptor @prepared-atom) (:descriptor car-pack))}
                      (or last-err {:error "all pin endpoints failed"}))
                    (let [ep (first eps)
                          car-res (when car-pack
                                    (loop [refreshed? false]
                                      (let [tr (a/<! (ensure-token! ep))]
                                        (if (:error tr)
                                          tr
                                          (let [tok (:token tr)
                                                hdrs (ep-headers ep {"Authorization" (str "Bearer " tok)
                                                                     "Content-Type" "application/vnd.ipld.car"})
                                                r (a/<! (tr/http-request! "POST" (str (:base-url ep) "/pins/v1/car")
                                                                          hdrs (:car-bytes car-pack) (:proxy ep) 1048576
                                                                          (pin-transfer-timeout-ms (count (:car-bytes car-pack)))))]
                                            (cond
                                              (and (not (:error r)) (#{200 201} (:status r))) {:ok true}
                                              (and (not (:error r)) (= 401 (:status r)) (not refreshed?) (invalidate-token! ep tok))
                                              (recur true)
                                              (:error r) r
                                              :else (parse-pin-err "POST /pins/v1/car" (:status r) (:body r))))))))
                          fallback? (and (some? car-res) (not (:ok car-res)) (= transfer-mode :auto) (car-fallback-err? car-res))]
                      (cond
                        (and car-res (:ok car-res))
                        (recur (rest eps) (inc ok) last-err)

                        (and car-res (not fallback?))
                        (recur (rest eps) ok car-res)

                        :else
                        (let [prep (or @prepared-atom
                                       (let [p (prepare-chunked plaintext k chunk-size)]
                                         (reset! prepared-atom p)
                                         p))
                              ur (a/<! (upload-chunked-to! ep (get (:descriptor prep) "cid")
                                                           (:manifest-bytes prep) (:chunks prep)
                                                           (if fallback? 1 concurrency)
                                                           (or fallback? caller-key?)))]
                          (if (:ok ur)
                            (recur (rest eps) (inc ok) last-err)
                            (recur (rest eps) ok ur))))))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn put-blob!
  ([client plaintext] (put-blob-with-options! client plaintext {}))
  ([client plaintext chunk-size] (put-blob-with-options! client plaintext {:chunk-size chunk-size})))

(defn put-blob-chunked!
  ([client plaintext] (put-blob-with-options! client plaintext {:transfer-mode :chunked}))
  ([client plaintext opts] (put-blob-with-options! client plaintext (assoc opts :transfer-mode :chunked))))

(defn- get-block-on! [ep cid-str max-bytes]
  (a/go
    (let [expected (w/cidv1-from-base32 cid-str)]
      (loop [attempt 0 refreshed? false]
        (let [tr (a/<! (ensure-token! ep))]
          (if (:error tr)
            tr
            (let [tok (:token tr)
                  hdrs (ep-headers ep {"Authorization" (str "Bearer " tok)})
                  r (a/<! (tr/http-request! "GET" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                            hdrs nil (:proxy ep) max-bytes (pin-block-timeout-ms max-bytes)))]
              (cond
                (and (not (:error r)) (= 200 (:status r)))
                (if (w/cidv1-verify-bytes expected (:body r))
                  {:data (:body r)}
                  {:error "block digest mismatch"})
                (and (not (:error r)) (= 401 (:status r)) (not refreshed?) (invalidate-token! ep tok))
                (recur attempt true)
                (and (not (:error r)) (= 429 (:status r)) (< attempt 6))
                (do (a/<! (a/timeout (pin-backoff-ms 429 attempt)))
                    (recur (inc attempt) refreshed?))
                (and (transient-pin-err? r) (< attempt 2))
                (do (a/<! (a/timeout (pin-backoff-ms (:status r) attempt)))
                    (recur (inc attempt) refreshed?))
                (:error r) r
                :else (parse-pin-err "GET /pins/v1/blocks" (:status r) (:body r))))))))))

(defn- download-chunked-from! [ep desc concurrency]
  (a/go
    (try
      (let [cid (str (or (get desc "cid") (:cid desc)))
            cs (or (get desc "chunk_size") (:chunk_size desc))
            sz (or (get desc "size") (:size desc))
            mr (str (or (get desc "merkle_root") (:merkle_root desc)))
            key (str (or (get desc "key") (:key desc)))
            mr-resp (a/<! (get-block-on! ep cid max-block-response-bytes))]
        (if (:error mr-resp)
          mr-resp
          (let [manifest (w/parse-json-raw (w/vec->utf8 (:data mr-resp)))
                chunks (get manifest "chunks")
                expected-cnt (if (zero? sz) 1 (js/Math.ceil (/ sz cs)))]
            (cond
              (or (not= 1 (get manifest "v"))
                  (not= cs (get manifest "chunk_size"))
                  (not= sz (get manifest "size"))
                  (not= mr (get manifest "merkle_root"))
                  (not (vector? chunks))
                  (not= (count chunks) expected-cnt)
                  (not (every? string? chunks)))
              {:error "manifest does not match descriptor"}
              (not= cid (w/canonical-manifest-cid cs sz mr chunks))
              {:error "manifest CID does not match descriptor"}
              :else
              (let [max-chunk-bytes (+ cs 16)
                    conc (min 8 (max 1 concurrency))
                    res (loop [off 0 acc []]
                          (if (>= off (count chunks))
                            {:chunks acc}
                            (let [batch (subvec chunks off (min (count chunks) (+ off conc)))
                                  chs (mapv #(get-block-on! ep % max-chunk-bytes) batch)
                                  [next-acc berr]
                                  (loop [cs-chs chs a acc e nil]
                                    (if-let [ch (first cs-chs)]
                                      (let [r (a/<! ch)]
                                        (if (:error r)
                                          (recur (rest cs-chs) a (or e r))
                                          (recur (rest cs-chs) (conj a (:data r)) e)))
                                      [a e]))]
                              (if berr
                                berr
                                (recur (+ off conc) next-acc)))))]
                (if (:error res)
                  res
                  ;; Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
                  (let [enc-chunks (:chunks res)
                        expected-root (b64url->vec mr)
                        computed-root (ap2b-merkle-root enc-chunks)]
                    (if-not (ct-eq-32? computed-root expected-root)
                      {:error "blob merkle_root mismatch"}
                      (let [pt (loop [i 0 out []]
                                 (if (< i expected-cnt)
                                   (let [chunk-pt (w/decrypt-blob-chunk key cs sz i (= (inc i) expected-cnt) (nth enc-chunks i))]
                                     (if (nil? chunk-pt)
                                       {:error "chunk decryption failed"}
                                       (recur (inc i) (into out chunk-pt))))
                                   out))]
                        (cond
                          (map? pt) pt
                          (not= (count pt) sz) {:error "decrypted blob size mismatch"}
                          :else {:data pt}))))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn get-blob-with-options!
  [client desc {:keys [max-bytes transfer-mode concurrency]
                :or {transfer-mode :auto concurrency default-chunked-concurrency}}]
  (a/go
    (try
      (let [clean (if (:allow-wire-url? client) desc (dissoc desc "url" :url))
            cid (str (or (get clean "cid") (:cid clean)))
            v (or (get clean "v") (:v clean))
            cs (or (get clean "chunk_size") (:chunk_size clean))
            sz (or (get clean "size") (:size clean))
            eff-max (if (and (number? max-bytes) (pos? max-bytes)) (min max-bytes max-blob-bytes) max-blob-bytes)
            _ (w/cidv1-from-base32 cid)]
        (if (or (not= 1 v)
                (not (js/Number.isInteger cs))
                (not (<= min-chunk-size cs max-chunk-size))
                (not (js/Number.isInteger sz))
                (neg? sz)
                (> sz eff-max))
          {:error "invalid blob descriptor or size exceeds max-bytes"}
          (let [desc-json (.stringify js/JSON (clj->js clean))
                car-cap (min eff-max default-max-car-bytes)
                est-car (estimated-car-bytes sz cs)
                try-car? (or (= transfer-mode :car) (and (= transfer-mode :auto) (<= est-car car-cap)))
                car-timeout-bytes (min car-cap (+ est-car 65536))]
            (loop [eps (:endpoints client) last-err nil]
              (if (empty? eps)
                (or last-err {:error "blob not found on any pin endpoint"})
                (let [ep (first eps)
                      car-res (when try-car?
                                (loop [refreshed? false]
                                  (let [tr (a/<! (ensure-token! ep))]
                                    (if (:error tr)
                                      tr
                                      (let [tok (:token tr)
                                            hdrs (ep-headers ep {"Authorization" (str "Bearer " tok)})
                                            r (a/<! (tr/http-request! "GET" (str (:base-url ep) "/pins/v1/car/" (js/encodeURIComponent cid))
                                                                      hdrs nil (:proxy ep) car-cap
                                                                      (pin-transfer-timeout-ms car-timeout-bytes)))]
                                        (cond
                                          (and (not (:error r)) (= 200 (:status r)))
                                          (try {:data (w/unpack-and-decrypt-car (:body r) desc-json car-cap)}
                                               (catch :default e {:error (or (.-message e) (str e)) :unpack-err? true}))
                                          (and (not (:error r)) (= 401 (:status r)) (not refreshed?) (invalidate-token! ep tok))
                                          (recur true)
                                          (:error r) r
                                          :else (parse-pin-err "GET /pins/v1/car" (:status r) (:body r))))))))
                      fallback? (and (some? car-res) (nil? (:data car-res)) (not (:unpack-err? car-res)) (= transfer-mode :auto) (car-fallback-err? car-res))]
                  (cond
                    (and car-res (:data car-res)) {:data (:data car-res)}
                    (and car-res (not fallback?)) (recur (rest eps) car-res)
                    (= transfer-mode :car) (recur (rest eps) car-res)
                    :else
                    (let [cr (a/<! (download-chunked-from! ep clean (if fallback? 1 concurrency)))]
                      (if (:data cr)
                        cr
                        (recur (rest eps) cr))))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn get-blob!
  ([client desc] (get-blob-with-options! client desc {}))
  ([client desc max-car-bytes] (get-blob-with-options! client desc {:max-bytes max-car-bytes})))

(defn get-blob-chunked!
  ([client desc] (get-blob-with-options! client desc {:transfer-mode :chunked}))
  ([client desc opts] (get-blob-with-options! client desc (assoc opts :transfer-mode :chunked))))

(defn put-block! [client data]
  (a/go
    (try
      (let [cid-str (w/cidv1-to-base32 (w/cidv1-raw-from-bytes data))]
        (loop [eps (:endpoints client) ok 0 last-err nil]
          (if (empty? eps)
            (if (pos? ok)
              {:cid cid-str}
              (or last-err {:error "all pin endpoints failed"}))
            (let [ep (first eps)
                  tr (a/<! (ensure-token! ep))]
              (if (:error tr)
                (recur (rest eps) ok tr)
                (let [hdrs (ep-headers ep {"Authorization" (str "Bearer " (:token tr))
                                           "Content-Type" "application/octet-stream"})
                      r (a/<! (tr/http-request! "PUT" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                                hdrs data (:proxy ep) 65536
                                                (pin-block-timeout-ms (count data))))]
                  (if (and (not (:error r)) (or (= 200 (:status r)) (= 201 (:status r))))
                    (recur (rest eps) (inc ok) last-err)
                    (recur (rest eps) ok (if (:error r) r {:error (str "PUT /pins/v1/blocks returned status " (:status r))})))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn get-block! [client cid-str]
  (a/go
    (try
      (let [expected (w/cidv1-from-base32 cid-str)]
        (loop [eps (:endpoints client) last-err nil]
          (if (empty? eps)
            (or last-err {:error "block not found on any pin endpoint"})
            (let [ep (first eps)
                  tr (a/<! (ensure-token! ep))]
              (if (:error tr)
                (recur (rest eps) tr)
                (let [hdrs (ep-headers ep {"Authorization" (str "Bearer " (:token tr))})
                      r (a/<! (tr/http-request! "GET" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                                hdrs nil (:proxy ep) max-block-response-bytes
                                                (pin-block-timeout-ms max-block-response-bytes)))]
                  (cond
                    (or (:error r) (not= 200 (:status r)))
                    (recur (rest eps) (if (:error r) r {:error (str "GET /pins/v1/blocks returned status " (:status r))}))
                    (not (w/cidv1-verify-bytes expected (:body r)))
                    (recur (rest eps) {:error "block digest mismatch"})
                    :else {:data (:body r)})))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn has-block! [client cid-str]
  (a/go
    (try
      (w/cidv1-from-base32 cid-str)
      (loop [eps (:endpoints client)]
        (if (empty? eps)
          {:exists false}
          (let [ep (first eps)
                tr (a/<! (ensure-token! ep))]
            (if (:error tr)
              (recur (rest eps))
              (let [hdrs (ep-headers ep {"Authorization" (str "Bearer " (:token tr))})
                    r (a/<! (tr/http-request! "HEAD" (str (:base-url ep) "/pins/v1/blocks/" cid-str)
                                              hdrs nil (:proxy ep) 4096 pin-meta-timeout-ms))]
                (if (and (not (:error r)) (= 200 (:status r)))
                  {:exists true}
                  (recur (rest eps))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn delete-pin! [client cid-str]
  (a/go
    (try
      (w/cidv1-from-base32 cid-str)
      (loop [eps (:endpoints client) ok false last-err nil]
        (if (empty? eps)
          (if ok {:ok true} (or last-err {:error "delete-pin! failed"}))
          (let [ep (first eps)
                tr (a/<! (ensure-token! ep))]
            (if (:error tr)
              (recur (rest eps) ok tr)
              (let [hdrs (ep-headers ep {"Authorization" (str "Bearer " (:token tr))})
                    r (a/<! (tr/http-request! "DELETE" (str (:base-url ep) "/pins/v1/pins/" cid-str)
                                              hdrs nil (:proxy ep) 65536 pin-meta-timeout-ms))]
                (if (and (not (:error r)) (or (= 200 (:status r)) (= 204 (:status r))))
                  (recur (rest eps) true last-err)
                  (recur (rest eps) ok (if (:error r) r {:error (str "DELETE /pins/v1/pins returned status " (:status r))}))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn pin-blob-store
  "Adapts a PinClient to the CRDT :blob-store {:put! :get!} interface."
  ([client] (pin-blob-store client default-chunk-size))
  ([client chunk-size]
   {:put! (fn [bytes]
            (a/go
              (let [r (a/<! (put-blob! client bytes chunk-size))]
                (if (:error r) r (:descriptor r)))))
    :get! (fn [desc]
            (a/go
              (let [r (a/<! (get-blob! client desc))]
                (if (:error r) r (:data r)))))}))

;; ---------------------------------------------------------------------------
;; Resumable AP2F v1 live DataChannel streaming
;; ---------------------------------------------------------------------------

(defn make-sender
  ([target-peer plaintext] (make-sender target-peer plaintext default-chunk-size default-window-chunks))
  ([target-peer plaintext chunk-size] (make-sender target-peer plaintext chunk-size default-window-chunks))
  ([target-peer plaintext chunk-size window-chunks]
   (let [key (w/generate-blob-key)
         tid (random-bytes 16)
         pt (vec plaintext)
         total-size (count pt)
         cnt (if (zero? total-size) 1 (js/Math.ceil (/ total-size chunk-size)))
         enc-chunks (mapv (fn [i]
                            (let [slice (if (zero? total-size)
                                          []
                                          (subvec pt (* i chunk-size) (min total-size (* (inc i) chunk-size))))]
                              (w/encrypt-blob-chunk key chunk-size total-size i (= (inc i) cnt) slice)))
                          (range cnt))
         chunk-cids (mapv #(w/cidv1-to-base32 (w/cidv1-raw-from-bytes %)) enc-chunks)
         root-b64u (bytes->u8url (w/blob-merkle-root enc-chunks))
         manifest-cid (w/canonical-manifest-cid chunk-size total-size root-b64u chunk-cids)
         proofs (mapv #(w/blob-merkle-proof enc-chunks %) (range cnt))]
     {:transfer-id tid
      :transfer-id-hex (w/vec->hex tid)
      :target-peer target-peer
      :descriptor {"v" 1 "cid" manifest-cid "key" key "size" total-size "merkle_root" root-b64u "chunk_size" chunk-size}
      :enc-chunks enc-chunks
      :proofs proofs
      :window (max 1 window-chunks)
      :max-range-requests (max 16 (* cnt 2))
      :state (atom {:next 0 :end cnt :acked 0 :high-water 0 :range-requests 0})})))

(defn sender-offer-frame [sender]
  (let [body (w/u8->vec (.encode text-encoder (.stringify js/JSON (clj->js (:descriptor sender)))))]
    (w/encode-ap2f-frame 0x01 (:transfer-id sender) 0 (count (:enc-chunks sender)) (:target-peer sender) body)))

(defn- sender-drain! [sender]
  (let [total (count (:enc-chunks sender))
        win (:window sender)
        st (:state sender)]
    (loop [out []]
      (let [{:keys [next end acked]} @st]
        (if (and (< next end) (>= next acked) (< (- next acked) win) (< (count out) win))
          (let [proof (nth (:proofs sender) next)
                ct (nth (:enc-chunks sender) next)
                plen (count proof)
                body (into [(bit-and (unsigned-bit-shift-right plen 8) 0xff)
                            (bit-and plen 0xff)]
                           (concat proof ct))
                frame (w/encode-ap2f-frame 0x03 (:transfer-id sender) next total (:target-peer sender) body)
                next' (inc next)]
            (swap! st (fn [s] (-> s (assoc :next next') (update :high-water max next'))))
            (recur (conj out frame)))
          out)))))

(defn sender-handle-frame! [sender from-peer raw]
  (try
    (if (not= from-peer (:target-peer sender))
      []
      (if-let [f (w/decode-ap2f-frame raw)]
        (if (or (not= (:transfer-id f) (:transfer-id sender))
                (str/blank? (:target-peer f))
                (= (:target-peer f) (:target-peer sender)))
          []
          (let [body (:body f)
                total (count (:enc-chunks sender))
                st (:state sender)]
            (case (:kind f)
              0x02 (if (and (= 8 (count body)) (< (:range-requests @st) (:max-range-requests sender)))
                     (let [start (read-u32be body 0)
                           end (min (read-u32be body 4) total)]
                       (if (>= start end)
                         []
                         (do (swap! st (fn [s] (-> s
                                                   (assoc :next start :end end :acked start)
                                                   (update :high-water max start)
                                                   (update :range-requests inc))))
                             (sender-drain! sender))))
                     [])
              0x04 (if (= 4 (count body))
                     (let [nxt (read-u32be body 0)
                           {:keys [acked high-water]} @st]
                       (if (or (> nxt high-water) (<= nxt acked))
                         []
                         (do (swap! st assoc :acked nxt)
                             (if (and (= nxt total) (= high-water total))
                               [(w/encode-ap2f-frame 0x05 (:transfer-id sender) total total (:target-peer sender) [])]
                               (sender-drain! sender)))))
                     [])
              [])))
        []))
    (catch :default _ [])))

(defn make-receiver
  ([self-peer] (make-receiver self-peer default-max-stream-bytes default-max-concurrent))
  ([self-peer max-blob-bytes] (make-receiver self-peer max-blob-bytes default-max-concurrent))
  ([self-peer max-blob-bytes max-concurrent]
   {:self-peer self-peer
    :max-blob-bytes max-blob-bytes
    :max-concurrent (max 1 max-concurrent)
    :seq-counter (atom 0)
    :transfers (atom {})}))

(defn- slot-key [from-peer tid-hex]
  (str from-peer "|" tid-hex))

(defn- next-contiguous [chunks]
  (loop [n 0]
    (if (contains? chunks n) (recur (inc n)) n)))

(defn- evict-for-peer! [recv peer]
  (let [ts @(:transfers recv)
        per-peer-cap (:max-concurrent recv)
        global-cap (* per-peer-cap 8)
        evict-from! (fn [target-peer]
                      (when-let [[vk _] (->> @(:transfers recv)
                                             (filter #(= (:from (val %)) target-peer))
                                             (sort-by (fn [[_ v]] [(if (:complete v) 1 0) (:seq v)]))
                                             first)]
                        (swap! (:transfers recv) dissoc vk)
                        true))]
    (if (>= (count (filter #(= (:from (val %)) peer) ts)) per-peer-cap)
      (evict-from! peer)
      (when (>= (count ts) global-cap)
        (when-let [[heavy _] (->> (frequencies (map :from (vals ts)))
                                  (sort-by (comp - val))
                                  first)]
          (evict-from! heavy))))))

(defn receiver-resume-request [recv tid-hex]
  (when-let [tr (->> (vals @(:transfers recv))
                     (filter #(and (= (:tid-hex %) tid-hex) (not (:complete %))))
                     (sort-by (comp - :seq))
                     first)]
    (let [start (next-contiguous (:chunks tr))
          body (into (u32be-bytes start) (u32be-bytes (:total tr)))]
      (w/encode-ap2f-frame 0x02 (:tid tr) start (:total tr) (:from tr) body))))

(defn receiver-take-completed! [recv tid-hex]
  (when-let [[sk tr] (->> @(:transfers recv)
                          (filter #(and (= (:tid-hex (val %)) tid-hex) (:complete (val %))))
                          (sort-by (comp - :seq val))
                          first)]
    (swap! (:transfers recv) dissoc sk)
    (vec (mapcat #(get-in tr [:chunks % :pt]) (range (:total tr))))))

(defn receiver-handle-frame! [recv from-peer raw]
  (let [empty {:replies [] :completed-transfer-id nil}]
    (try
      (if (or (str/blank? from-peer) (= from-peer (:self-peer recv)))
        empty
        (if-let [f (w/decode-ap2f-frame raw)]
          (if (not= (:target-peer f) (:self-peer recv))
            empty
            (let [tid-hex (w/vec->hex (:transfer-id f))
                  sk (slot-key from-peer tid-hex)
                  body (:body f)]
              (case (:kind f)
                0x01
                (if-let [canon-json (w/validate-blob-descriptor-json body (:max-blob-bytes recv) false)]
                  (let [d (js->clj (.parse js/JSON canon-json))
                        sz (get d "size")
                        cs (get d "chunk_size")
                        mr (get d "merkle_root")]
                    (if-let [ex (get @(:transfers recv) sk)]
                      (if (:complete ex)
                        empty
                        (let [start (next-contiguous (:chunks ex))
                              rb (into (u32be-bytes start) (u32be-bytes (:total ex)))]
                          {:replies [(w/encode-ap2f-frame 0x02 (:tid ex) start (:total ex) from-peer rb)]
                           :completed-transfer-id nil}))
                      (do
                        (evict-for-peer! recv from-peer)
                        (let [root (b64url->vec mr)
                              total (if (zero? sz) 1 (js/Math.ceil (/ sz cs)))]
                          (if (not= 32 (count root))
                            empty
                            (let [seq-n (swap! (:seq-counter recv) inc)
                                  rb (into (u32be-bytes 0) (u32be-bytes total))]
                              (swap! (:transfers recv) assoc sk
                                     {:from from-peer :tid (:transfer-id f) :tid-hex tid-hex :desc d
                                      :root root :total total :chunks {} :complete false :seq seq-n})
                              {:replies [(w/encode-ap2f-frame 0x02 (:transfer-id f) 0 total from-peer rb)]
                               :completed-transfer-id nil}))))))
                  empty)

                0x03
                (let [tr (get @(:transfers recv) sk)]
                  (if (or (nil? tr) (:complete tr) (>= (:index f) (:total tr)) (< (count body) 2))
                    empty
                    (let [plen (bit-or (bit-shift-left (nth body 0) 8) (nth body 1))]
                      (if (< (count body) (+ 2 plen))
                        empty
                        (let [proof (subvec body 2 (+ 2 plen))
                              ct (subvec body (+ 2 plen))]
                          (if-not (w/verify-blob-merkle-proof ct proof (:root tr))
                            empty
                            (let [d (:desc tr)
                                  pt (w/decrypt-blob-chunk (get d "key") (get d "chunk_size") (get d "size")
                                                           (:index f) (= (inc (:index f)) (:total tr)) ct)]
                              (if (nil? pt)
                                empty
                                (let [chunks' (if (contains? (:chunks tr) (:index f))
                                                (:chunks tr)
                                                (assoc (:chunks tr) (:index f)
                                                       {:cid (w/cidv1-to-base32 (w/cidv1-raw-from-bytes ct))
                                                        :pt pt}))
                                      nxt (next-contiguous chunks')
                                      done? (= nxt (:total tr))]
                                  (if (and done?
                                           (not= (w/canonical-manifest-cid
                                                  (get d "chunk_size")
                                                  (get d "size")
                                                  (get d "merkle_root")
                                                  (mapv #(get-in chunks' [% :cid]) (range (:total tr))))
                                                 (get d "cid")))
                                    (do (swap! (:transfers recv) dissoc sk) empty)
                                    (do
                                      (swap! (:transfers recv) assoc sk (assoc tr :chunks chunks' :complete done?))
                                      {:replies [(w/encode-ap2f-frame 0x04 (:tid tr) nxt (:total tr) from-peer (u32be-bytes nxt))]
                                       :completed-transfer-id (when done? tid-hex)})))))))))))

                0x06
                (do (swap! (:transfers recv) dissoc sk) empty)

                empty)))
          empty))
      (catch :default _ empty))))
