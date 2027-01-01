(ns ap2p.impl.crdt
  "Internal AP2C v1 codec, SHA-256 helper, snapshot reassembler, and Yjs /
   Automerge sync providers backed by core.async."
  (:require [clojure.core.async :as a :refer [chan put! close!]]
            [clojure.core.async.impl.protocols :as ap]
            [clojure.string :as str]
            [ap2p.impl.wasm :as w]
            [ap2p.mailbox :as mbx]
            [ap2p.room :as room]))

(def ^:const ap2c-version 1)
(def ^:const flag-has-target-peer 1)
(def ^:const min-header-len 10)
(def ^:const seg-header-len 12)
(def ^:const default-max-inline-bytes 45056)
(def ^:const default-compact-every 32)
(def ^:const default-max-segments 16)
(def ^:const default-batch-interval-ms 300)
(def ^:const default-max-concurrent-snaps 8)
(def ^:const default-snap-ttl-ms 300000)
(def ^:const default-max-seen 4096)
(def ^:const default-max-pending-bytes 8388608)
(def ^:const default-max-blob-bytes 16777216)
(def ^:const default-blob-timeout-ms 30000)

(defn- blob-transfer-timeout-ms [n-bytes]
  (let [n (if (and (number? n-bytes) (pos? n-bytes)) n-bytes 0)]
    (min 600000 (max 45000 (+ (* 1000 (js/Math.ceil (/ n 1024))) 30000)))))
(def ^:const max-awareness-per-frame 64)
(def ^:const max-awareness-per-peer 64)
(def ^:const sync-step1-cooldown-ms 500)
(def ^:const max-doc-id-bytes 255)
(def ^:const max-segments-hard 65535)

(def ^:private magic-bytes [0x41 0x50 0x32 0x43])

(def ^:private engine->byte {:yjs 0x01 :automerge 0x02 :custom 0x03})
(def ^:private byte->engine {0x01 :yjs 0x02 :automerge 0x03 :custom})

(def ^:private kind->byte
  {:sync-step1 0x01
   :sync-step2 0x02
   :live-update 0x03
   :awareness 0x04
   :mailbox-delta 0x10
   :mailbox-snapshot-inline 0x11
   :mailbox-snapshot-segment 0x12
   :mailbox-snapshot-blob-ref 0x13})

(def ^:private byte->kind
  {0x01 :sync-step1
   0x02 :sync-step2
   0x03 :live-update
   0x04 :awareness
   0x10 :mailbox-delta
   0x11 :mailbox-snapshot-inline
   0x12 :mailbox-snapshot-segment
   0x13 :mailbox-snapshot-blob-ref})

(def ^:private text-encoder (js/TextEncoder.))
(def ^:private text-decoder (js/TextDecoder. "utf-8" #js {:fatal true}))

(defn- ->u8 [x]
  (cond
    (instance? js/Uint8Array x) x
    (sequential? x) (js/Uint8Array. (clj->js x))
    :else (throw (ex-info "expected Uint8Array or byte sequence" {:type (type x)}))))

(defn- u8->vec [^js u8]
  (let [n (.-length u8)]
    (loop [i 0 out (transient [])]
      (if (< i n)
        (recur (inc i) (conj! out (aget u8 i)))
        (persistent! out)))))

(defn- concat-u8 [parts]
  (let [total (reduce #(+ %1 (.-length ^js %2)) 0 parts)
        out (js/Uint8Array. total)]
    (loop [ps (seq parts) off 0]
      (if-not ps
        out
        (let [^js p (first ps)]
          (.set out p off)
          (recur (next ps) (+ off (.-length p))))))))

(defn- bytes->hex [^js u8]
  (let [sb (js/Array.)]
    (dotimes [i (.-length u8)]
      (.push sb (.padStart (.toString (aget u8 i) 16) 2 "0")))
    (.join sb "")))

(defn- u8->b64url [^js u8]
  (if (exists? js/Buffer)
    (.toString (js/Buffer.from u8) "base64url")
    (let [sb (js/Array.)]
      (dotimes [i (.-length u8)]
        (.push sb (js/String.fromCharCode (aget u8 i))))
      (-> (js/btoa (.join sb ""))
          (str/replace "+" "-")
          (str/replace "/" "_")
          (str/replace #"=+$" "")))))

(defn- hex->u8-16 [hex]
  (when-not (and (string? hex) (re-matches #"[0-9a-f]{32}" hex))
    (throw (ex-info "invalid target-peer: expected 32 lowercase hex chars" {:error :bad-peer-id})))
  (let [out (js/Uint8Array. 16)]
    (dotimes [i 16]
      (aset out i (js/parseInt (subs hex (* i 2) (+ (* i 2) 2)) 16)))
    out))

(defn- bytes-equal? [^js a ^js b]
  (and (= (.-length a) (.-length b))
       (loop [i 0]
         (cond
           (= i (.-length a)) true
           (not= (aget a i) (aget b i)) false
           :else (recur (inc i))))))

;; Pure-JS SHA-256 (FIPS 180-4) so Node and unbundled browsers behave identically.
(def ^:private sha256-k
  (js/Uint32Array.
   #js [0x428a2f98 0x71374491 0xb5c0fbcf 0xe9b5dba5 0x3956c25b 0x59f111f1 0x923f82a4 0xab1c5ed5
        0xd807aa98 0x12835b01 0x243185be 0x550c7dc3 0x72be5d74 0x80deb1fe 0x9bdc06a7 0xc19bf174
        0xe49b69c1 0xefbe4786 0x0fc19dc6 0x240ca1cc 0x2de92c6f 0x4a7484aa 0x5cb0a9dc 0x76f988da
        0x983e5152 0xa831c66d 0xb00327c8 0xbf597fc7 0xc6e00bf3 0xd5a79147 0x06ca6351 0x14292967
        0x27b70a85 0x2e1b2138 0x4d2c6dfc 0x53380d13 0x650a7354 0x766a0abb 0x81c2c92e 0x92722c85
        0xa2bfe8a1 0xa81a664b 0xc24b8b70 0xc76c51a3 0xd192e819 0xd6990624 0xf40e3585 0x106aa070
        0x19a4c116 0x1e376c08 0x2748774c 0x34b0bcb5 0x391c0cb3 0x4ed8aa4a 0x5b9cca4f 0x682e6ff3
        0x748f82ee 0x78a5636f 0x84c87814 0x8cc70208 0x90befffa 0xa4506ceb 0xbef9a3f7 0xc67178f2]))

(defn- ror32 [x n]
  (bit-or (unsigned-bit-shift-right x n) (bit-shift-left x (- 32 n))))

(defn- sha256 [^js data]
  (let [dlen (.-length data)
        bit-len (* dlen 8)
        pad-len (mod (- 64 (mod (+ dlen 9) 64)) 64)
        buf (js/Uint8Array. (+ dlen 9 pad-len))
        _ (.set buf data 0)
        _ (aset buf dlen 0x80)
        dv (js/DataView. (.-buffer buf))
        hi (js/Math.floor (/ bit-len 0x100000000))
        lo (unsigned-bit-shift-right bit-len 0)
        _ (.setUint32 dv (- (.-length buf) 8) hi false)
        _ (.setUint32 dv (- (.-length buf) 4) lo false)
        w (js/Uint32Array. 64)
        h (js/Uint32Array. #js [0x6a09e667 0xbb67ae85 0x3c6ef372 0xa54ff53a
                                0x510e527f 0x9b05688c 0x1f83d9ab 0x5be0cd19])]
    (loop [off 0]
      (when (< off (.-length buf))
        (dotimes [i 16]
          (aset w i (.getUint32 dv (+ off (* i 4)) false)))
        (loop [i 16]
          (when (< i 64)
            (let [x (aget w (- i 15))
                  y (aget w (- i 2))
                  s0 (bit-xor (ror32 x 7) (ror32 x 18) (unsigned-bit-shift-right x 3))
                  s1 (bit-xor (ror32 y 17) (ror32 y 19) (unsigned-bit-shift-right y 10))]
              (aset w i (unsigned-bit-shift-right (+ (aget w (- i 16)) s0 (aget w (- i 7)) s1) 0))
              (recur (inc i)))))
        (let [a (atom (aget h 0)) b (atom (aget h 1)) c (atom (aget h 2)) d (atom (aget h 3))
              e (atom (aget h 4)) f (atom (aget h 5)) g (atom (aget h 6)) hh (atom (aget h 7))]
          (dotimes [i 64]
            (let [s1 (bit-xor (ror32 @e 6) (ror32 @e 11) (ror32 @e 25))
                  ch (bit-xor (bit-and @e @f) (bit-and (bit-not @e) @g))
                  t1 (unsigned-bit-shift-right (+ @hh s1 ch (aget sha256-k i) (aget w i)) 0)
                  s0 (bit-xor (ror32 @a 2) (ror32 @a 13) (ror32 @a 22))
                  maj (bit-xor (bit-and @a @b) (bit-and @a @c) (bit-and @b @c))
                  t2 (unsigned-bit-shift-right (+ s0 maj) 0)]
              (reset! hh @g) (reset! g @f) (reset! f @e)
              (reset! e (unsigned-bit-shift-right (+ @d t1) 0))
              (reset! d @c) (reset! c @b) (reset! b @a)
              (reset! a (unsigned-bit-shift-right (+ t1 t2) 0))))
          (aset h 0 (unsigned-bit-shift-right (+ (aget h 0) @a) 0))
          (aset h 1 (unsigned-bit-shift-right (+ (aget h 1) @b) 0))
          (aset h 2 (unsigned-bit-shift-right (+ (aget h 2) @c) 0))
          (aset h 3 (unsigned-bit-shift-right (+ (aget h 3) @d) 0))
          (aset h 4 (unsigned-bit-shift-right (+ (aget h 4) @e) 0))
          (aset h 5 (unsigned-bit-shift-right (+ (aget h 5) @f) 0))
          (aset h 6 (unsigned-bit-shift-right (+ (aget h 6) @g) 0))
          (aset h 7 (unsigned-bit-shift-right (+ (aget h 7) @hh) 0)))
        (recur (+ off 64))))
    (let [out (js/Uint8Array. 32)
          odv (js/DataView. (.-buffer out))]
      (dotimes [i 8]
        (.setUint32 odv (* i 4) (aget h i) false))
      out)))

(defn- namespaced-digest-key [prefix ^js u8]
  (let [p (.encode text-encoder prefix)]
    (bytes->hex (.subarray (sha256 (concat-u8 [p u8])) 0 16))))

;; ---------------------------------------------------------------------------
;; Validation helpers
;; ---------------------------------------------------------------------------

(defn- validate-doc-id [doc-id]
  (let [^js u8 (.encode text-encoder (str doc-id))
        n (.-length u8)]
    (when (or (< n 1) (> n max-doc-id-bytes))
      (throw (ex-info "doc-id must be 1..=255 UTF-8 bytes" {:doc-id doc-id})))
    doc-id))

(defn- validate-pos-int [v name max-val]
  (when (or (not (integer? v)) (< v 1) (and max-val (> v max-val)))
    (throw (ex-info (str "invalid " name ": expected positive integer") {:value v})))
  v)

;; ---------------------------------------------------------------------------
;; AP2C v1 codec
;; ---------------------------------------------------------------------------

(defn ap2c-frame? [bytes]
  (cond
    (instance? js/Uint8Array bytes)
    (and (>= (.-length ^js bytes) 4)
         (= (aget ^js bytes 0) 0x41)
         (= (aget ^js bytes 1) 0x50)
         (= (aget ^js bytes 2) 0x32)
         (= (aget ^js bytes 3) 0x43))

    (vector? bytes)
    (and (>= (count bytes) 4)
         (= (nth bytes 0) 0x41)
         (= (nth bytes 1) 0x50)
         (= (nth bytes 2) 0x32)
         (= (nth bytes 3) 0x43))

    (sequential? bytes)
    (let [s (take 4 bytes)]
      (= s magic-bytes))

    :else false))

(defn- encode-frame-u8 [{:keys [engine kind doc-id target-peer body]}]
  (let [eng-b (get engine->byte engine)
        knd-b (get kind->byte kind)
        _ (when-not (and eng-b knd-b)
            (throw (ex-info "invalid AP2C engine or kind" {:engine engine :kind kind})))
        ^js doc-u8 (.encode text-encoder (str doc-id))
        dlen (.-length doc-u8)
        _ (when (or (< dlen 1) (> dlen max-doc-id-bytes))
            (throw (ex-info "doc-id must be 1..=255 UTF-8 bytes" {:doc-id doc-id})))
        has-target? (and (some? target-peer) (not (str/blank? target-peer)))
        ^js target-u8 (if has-target? (hex->u8-16 target-peer) (js/Uint8Array. 0))
        ^js body-u8 (->u8 body)
        out (js/Uint8Array. (+ min-header-len dlen (.-length target-u8) (.-length body-u8)))]
    (dotimes [i 4] (aset out i (nth magic-bytes i)))
    (aset out 4 ap2c-version)
    (aset out 5 eng-b)
    (aset out 6 knd-b)
    (aset out 7 (if has-target? flag-has-target-peer 0))
    (aset out 8 (bit-and (unsigned-bit-shift-right dlen 8) 0xff))
    (aset out 9 (bit-and dlen 0xff))
    (.set out doc-u8 10)
    (when has-target? (.set out target-u8 (+ 10 dlen)))
    (.set out body-u8 (+ 10 dlen (.-length target-u8)))
    out))

(defn encode-frame [frame]
  (u8->vec (encode-frame-u8 frame)))

(defn- decode-frame-u8 [bytes]
  (when (ap2c-frame? bytes)
    (let [^js u8 (->u8 bytes)]
      (when (and (>= (.-length u8) min-header-len) (= (aget u8 4) ap2c-version))
        (let [engine (get byte->engine (aget u8 5))
              kind (get byte->kind (aget u8 6))
              flags (aget u8 7)
              flags-ok? (zero? (bit-and flags (bit-not flag-has-target-peer)))
              has-target? (pos? (bit-and flags flag-has-target-peer))
              dlen (bit-or (bit-shift-left (aget u8 8) 8) (aget u8 9))
              doc-end (+ 10 dlen)]
          (when (and engine kind flags-ok? (>= dlen 1) (<= dlen max-doc-id-bytes) (>= (.-length u8) doc-end))
            (when-let [doc-id (try (.decode text-decoder (.subarray u8 10 doc-end)) (catch :default _ nil))]
              (when (or (not has-target?) (>= (.-length u8) (+ doc-end 16)))
                (let [target (when has-target? (bytes->hex (.subarray u8 doc-end (+ doc-end 16))))
                      off (if has-target? (+ doc-end 16) doc-end)]
                  {:engine engine
                   :kind kind
                   :doc-id doc-id
                   :target-peer target
                   :body-u8 (.slice u8 off)})))))))))

(defn decode-frame [bytes]
  (when-let [{:keys [engine kind doc-id target-peer body-u8]} (decode-frame-u8 bytes)]
    (cond-> {:engine engine
             :kind kind
             :doc-id doc-id
             :body (u8->vec body-u8)}
      target-peer (assoc :target-peer target-peer))))

(defn- encode-segment-u8 [^js snap-id seg-index seg-total ^js slice-u8]
  (when (or (< seg-total 1) (> seg-total max-segments-hard) (< seg-index 0) (>= seg-index seg-total))
    (throw (ex-info "invalid segment index/total" {:seg-index seg-index :seg-total seg-total})))
  (let [out (js/Uint8Array. (+ seg-header-len (.-length slice-u8)))]
    (.set out snap-id 0)
    (aset out 8 (bit-and (unsigned-bit-shift-right seg-index 8) 0xff))
    (aset out 9 (bit-and seg-index 0xff))
    (aset out 10 (bit-and (unsigned-bit-shift-right seg-total 8) 0xff))
    (aset out 11 (bit-and seg-total 0xff))
    (.set out slice-u8 seg-header-len)
    out))

(defn- decode-segment-u8 [^js body-u8 max-segs]
  (when (>= (.-length body-u8) seg-header-len)
    (let [seg-index (bit-or (bit-shift-left (aget body-u8 8) 8) (aget body-u8 9))
          seg-total (bit-or (bit-shift-left (aget body-u8 10) 8) (aget body-u8 11))]
      (when (and (>= seg-total 1) (<= seg-total (min max-segs max-segments-hard)) (< seg-index seg-total))
        {:snap-id (.subarray body-u8 0 8)
         :seg-index seg-index
         :seg-total seg-total
         :data (.subarray body-u8 seg-header-len)}))))

;; ---------------------------------------------------------------------------
;; lib0 varuint awareness clientID ownership filter
;; ---------------------------------------------------------------------------

(defn- read-varuint [^js buf pos]
  (loop [i (:i pos) num 0 mult 1 shift 0]
    (when (and (< shift 53) (< i (.-length buf)))
      (let [b (aget buf i)
            num' (+ num (* (bit-and b 0x7f) mult))]
        (if (zero? (bit-and b 0x80))
          {:val num' :next (inc i)}
          (recur (inc i) num' (* mult 128) (+ shift 7)))))))

(defn- write-varuint! [^js out n]
  (loop [v (js/Math.floor n)]
    (if (> v 0x7f)
      (do (.push out (bit-or 0x80 (bit-and v 0x7f)))
          (recur (js/Math.floor (/ v 128))))
      (.push out (bit-and v 0x7f)))))

(defn- filter-awareness-update [^js body from local-cid owners-atom peer-aw-atom]
  (when-let [{cnt :val p0 :next} (read-varuint body {:i 0})]
    (when (and (pos? cnt) (<= cnt max-awareness-per-frame))
      (let [kept (js/Array.)
            ok? (loop [idx 0 pos p0]
                  (if (>= idx cnt)
                    true
                    (let [r-cid (read-varuint body {:i pos})
                          r-clk (when r-cid (read-varuint body {:i (:next r-cid)}))
                          r-len (when r-clk (read-varuint body {:i (:next r-clk)}))]
                      (if-not (and r-cid r-clk r-len (<= (+ (:next r-len) (:val r-len)) (.-length body)))
                        false
                        (let [cid (:val r-cid)
                              clk (:val r-clk)
                              slen (:val r-len)
                              start (:next r-len)
                              end (+ start slen)
                              state-bytes (.subarray body start end)
                              owner (get @owners-atom cid)
                              owned (get @peer-aw-atom from #{})]
                          (cond
                            (= cid local-cid) nil
                            (and (some? owner) (not= owner from)) nil
                            (and (nil? owner) (>= (count owned) max-awareness-per-peer)) nil
                            :else (do
                                    (when (nil? owner)
                                      (swap! owners-atom assoc cid from)
                                      (swap! peer-aw-atom update from (fnil conj #{}) cid))
                                    (.push kept #js [cid clk state-bytes])))
                          (recur (inc idx) end))))))]
        (when (and ok? (pos? (.-length kept)))
          (let [out (js/Array.)]
            (write-varuint! out (.-length kept))
            (dotimes [i (.-length kept)]
              (let [item (aget kept i)
                    cid (aget item 0)
                    clk (aget item 1)
                    ^js sb (aget item 2)]
                (write-varuint! out cid)
                (write-varuint! out clk)
                (write-varuint! out (.-length sb))
                (dotimes [j (.-length sb)]
                  (.push out (aget sb j)))))
            (js/Uint8Array. out)))))))

;; ---------------------------------------------------------------------------
;; Dedup & snapshot reassembly
;; ---------------------------------------------------------------------------

(defn- make-seen []
  (atom {:set #{} :order (.-EMPTY cljs.core/PersistentQueue)}))

(defn- seen-has? [seen-atom digest]
  (contains? (:set @seen-atom) digest))

(defn- seen-add! [seen-atom digest]
  (let [added? (atom false)]
    (swap! seen-atom (fn [{:keys [set order] :as st}]
                       (if (contains? set digest)
                         (do (reset! added? false) st)
                         (let [set' (conj set digest)
                               order' (conj order digest)]
                           (reset! added? true)
                           (if (> (count order') default-max-seen)
                             {:set (disj set' (peek order')) :order (pop order')}
                             {:set set' :order order'})))))
    @added?))

(defn- make-reassembler [max-segs]
  {:max-segs (min max-segs max-segments-hard)
   :pending (atom {})
   :buffered-bytes (atom 0)})

(defn- reassembler-push! [{:keys [max-segs pending buffered-bytes]} ^js body-u8]
  (let [now (js/Date.now)]
    (doseq [[k v] @pending]
      (when (> (- now (:created-at v)) default-snap-ttl-ms)
        (swap! buffered-bytes #(max 0 (- % (:total-bytes v))))
        (swap! pending dissoc k)))
    (when-let [{:keys [snap-id seg-index seg-total data]} (decode-segment-u8 body-u8 max-segs)]
      (let [k (bytes->hex snap-id)
            cur (get @pending k)]
        (cond
          (and cur (not= (:seg-total cur) seg-total))
          nil
          :else
          (let [entry (or cur (do (when (>= (count @pending) default-max-concurrent-snaps)
                                    (let [[old-k old-v] (apply min-key #(:created-at (val %)) @pending)]
                                      (swap! buffered-bytes #(max 0 (- % (:total-bytes old-v))))
                                      (swap! pending dissoc old-k)))
                                  {:snap-id (.slice snap-id)
                                   :seg-total seg-total
                                   :created-at now
                                   :total-bytes 0
                                   :parts {}}))
                already? (contains? (:parts entry) seg-index)]
            (if (and (not already?) (> (+ @buffered-bytes (.-length data)) default-max-pending-bytes))
              nil
              (let [entry' (if already?
                             entry
                             (let [copy (.slice data)]
                               (swap! buffered-bytes + (.-length copy))
                               (-> entry
                                   (update :parts assoc seg-index copy)
                                   (update :total-bytes + (.-length copy)))))]
                (if (< (count (:parts entry')) seg-total)
                  (do (swap! pending assoc k entry') nil)
                  (let [_ (swap! pending dissoc k)
                        _ (swap! buffered-bytes #(max 0 (- % (:total-bytes entry'))))
                        ordered (mapv #(get (:parts entry') %) (range seg-total))
                        full (concat-u8 ordered)
                        digest (.subarray (sha256 full) 0 8)]
                    (when (bytes-equal? digest (:snap-id entry'))
                      full)))))))))))

(defn- valid-blob-url? [s]
  (and (string? s)
       (pos? (count s))
       (<= (count s) 512)
       (w/validate-blob-url s)))

(defn- parse-blob-descriptor [^js body-u8]
  (try
    (let [m (js->clj (.parse js/JSON (.decode text-decoder body-u8)) :keywordize-keys true)
          url-ok? (or (nil? (:url m)) (valid-blob-url? (:url m)))]
      (when (and (map? m)
                 (= 1 (:v m))
                 (string? (:cid m)) (pos? (count (:cid m))) (<= (count (:cid m)) 256)
                 (string? (:key m)) (pos? (count (:key m))) (<= (count (:key m)) 256)
                 (integer? (:size m)) (pos? (:size m)) (<= (:size m) default-max-blob-bytes)
                 (string? (:merkle_root m)) (pos? (count (:merkle_root m))) (<= (count (:merkle_root m)) 256)
                 (integer? (:chunk_size m)) (pos? (:chunk_size m)) (<= (:chunk_size m) default-max-blob-bytes)
                 url-ok?)
        (cond-> {:v 1
                 :cid (:cid m)
                 :key (:key m)
                 :size (:size m)
                 :merkle_root (:merkle_root m)
                 :chunk_size (:chunk_size m)}
          (:url m) (assoc :url (:url m)))))
    (catch :default _ nil)))

(defn- verify-blob-bytes? [desc ^js data]
  (and (= (.-length data) (:size desc))
       (or (= (u8->b64url (sha256 data)) (:merkle_root desc))
           (and (string? (:cid desc))
                (str/starts-with? (:cid desc) "bafkrei")
                (try (w/verify-blob-plaintext (.stringify js/JSON (clj->js desc)) (u8->vec data))
                     (catch :default _ false))))))

(defn- await-value [x timeout-ms]
  (let [ch (chan 1)
        done? (atom false)
        timer (js/setTimeout (fn []
                               (when (compare-and-set! done? false true)
                                 (put! ch {:error "blob fetch timed out"})
                                 (close! ch)))
                             timeout-ms)]
    (when (.-unref timer) (.unref timer))
    (let [finish! (fn [v]
                    (when (compare-and-set! done? false true)
                      (js/clearTimeout timer)
                      (put! ch v)
                      (close! ch)))]
      (try
        (cond
          (and x (fn? (.-then x)))
          (-> x
              (.then (fn [v] (finish! {:ok v})))
              (.catch (fn [e] (finish! {:error (or (.-message e) (str e))}))))
          (and x (satisfies? ap/ReadPort x))
          (a/go (let [v (a/<! x)]
                  (if (and (map? v) (:error v))
                    (finish! v)
                    (finish! {:ok v}))))
          :else
          (finish! {:ok x}))
        (catch :default e
          (finish! {:error (or (.-message e) (str e))}))))
    ch))

(defn- body-cap-for [doc-id max-inline-bytes]
  (let [doc-len (.-length (.encode text-encoder (str doc-id)))]
    (max 1 (- max-inline-bytes (+ min-header-len doc-len)))))

(defn- deposit-snapshot! [{:keys [mailbox engine doc-id snapshot max-inline-bytes max-segments blob-store seen]}]
  (a/go
    (try
      (let [^js snap (->u8 snapshot)
            body-cap (body-cap-for doc-id max-inline-bytes)]
        (cond
          (<= (.-length snap) body-cap)
          (let [res (or (a/<! (mbx/deposit-bytes! mailbox (encode-frame {:engine engine :kind :mailbox-snapshot-inline :doc-id doc-id :body (u8->vec snap)})))
                        {:error "mailbox deposit channel closed"})]
            (when-not (:error res)
              (seen-add! seen (namespaced-digest-key "mbx:" snap)))
            res)

          blob-store
          (if (> (.-length snap) default-max-blob-bytes)
            {:error "snapshot exceeds maximum blob size"}
            (let [p (try ((:put! blob-store) (u8->vec snap))
                         (catch :default e
                           {:error (or (.-message e) (str e))}))
                  res (if (and (map? p) (:error p))
                        p
                        (or (a/<! (await-value p (blob-transfer-timeout-ms (.-byteLength snap))))
                            {:error "blob store channel closed"}))]
              (if (:error res)
                res
                (let [desc (:ok res)
                      ^js desc-u8 (.encode text-encoder (.stringify js/JSON (clj->js desc)))
                      validated (parse-blob-descriptor desc-u8)]
                  (if-not (and validated (verify-blob-bytes? validated snap))
                    {:error "blob-store :put! returned descriptor failing validation"}
                    (let [frame-u8 (encode-frame-u8 {:engine engine :kind :mailbox-snapshot-blob-ref :doc-id doc-id :body desc-u8})
                          dep-res (or (a/<! (mbx/deposit-bytes! mailbox (u8->vec frame-u8)))
                                      {:error "mailbox deposit channel closed"})]
                      (when-not (:error dep-res)
                        (seen-add! seen (namespaced-digest-key "mbx:" snap))
                        (seen-add! seen (namespaced-digest-key "blob-ok:" (.encode text-encoder (:cid validated)))))
                      dep-res))))))

          :else
          (let [cap (max 1 (- body-cap seg-header-len))
                total (js/Math.ceil (/ (.-length snap) cap))]
            (if (or (> total max-segments) (> total max-segments-hard))
              {:error (str "snapshot exceeds max-segments (" max-segments "); configure :blob-store")}
              (let [snap-id (.subarray (sha256 snap) 0 8)]
                (loop [i 0 last-res {:ok true}]
                  (if (>= i total)
                    (do (seen-add! seen (namespaced-digest-key "mbx:" snap))
                        last-res)
                    (let [start (* i cap)
                          end (min (.-length snap) (+ start cap))
                          seg-u8 (encode-segment-u8 snap-id i total (.subarray snap start end))
                          res (or (a/<! (mbx/deposit-bytes! mailbox (encode-frame {:engine engine :kind :mailbox-snapshot-segment :doc-id doc-id :body (u8->vec seg-u8)})))
                                  {:error "mailbox deposit channel closed"})]
                      (if (:error res)
                        res
                        (recur (inc i) res))))))))))
      (catch :default e
        {:error (or (.-message e) (str e))}))))

(defn- safe-parse-ap2c [m engine doc-id]
  (try
    (when (and (= "bin" (get m "kind")) (string? (get m "d")))
      (let [bin (w/b64->vec (get m "d"))
            frame (when (ap2c-frame? bin) (decode-frame-u8 bin))]
        (when (and frame (= engine (:engine frame)) (= doc-id (:doc-id frame)))
          frame)))
    (catch :default _ nil)))

;; ---------------------------------------------------------------------------
;; Yjs provider
;; ---------------------------------------------------------------------------

(defn connect-yjs!
  "Binds a Yjs doc (+ optional awareness) to an AP2P room and/or mailbox."
  [{:keys [^js doc ^js Y room mailbox doc-id ^js awareness ^js awareness-protocol blob-store allow-wire-blob-urls?
           batch-interval-ms max-inline-bytes compact-every-updates max-snapshot-segments
           poll-interval-ms sync-on-start?]
    :or {doc-id "default"
         allow-wire-blob-urls? false
         batch-interval-ms default-batch-interval-ms
         max-inline-bytes default-max-inline-bytes
         compact-every-updates default-compact-every
         max-snapshot-segments default-max-segments
         sync-on-start? true}}]
  (validate-doc-id doc-id)
  (validate-pos-int batch-interval-ms "batch-interval-ms" nil)
  (validate-pos-int max-inline-bytes "max-inline-bytes" nil)
  (validate-pos-int compact-every-updates "compact-every-updates" nil)
  (validate-pos-int max-snapshot-segments "max-snapshot-segments" max-segments-hard)
  (when poll-interval-ms (validate-pos-int poll-interval-ms "poll-interval-ms" nil))
  (let [origin-token #js {:ap2p-yjs true}
        seen (make-seen)
        reassembler (make-reassembler max-snapshot-segments)
        peer-aw (atom {})
        aw-owners (atom {})
        step1-cooldown (atom {})
        pending (atom [])
        since-compact (atom 0)
        batch-timer (atom nil)
        poll-timer (atom nil)
        closed? (atom false)
        sync-in-flight? (atom false)
        flush-in-flight? (atom false)
        flush-waiters (atom [])
        flush-retries (atom 0)
        events (chan (a/dropping-buffer 256))
        send-frame! (fn [kind body target]
                      (when (and room (not @closed?))
                        (room/send-bytes! room (encode-frame {:engine :yjs :kind kind :doc-id doc-id :target-peer target :body body}))))
        broadcast-awareness! (fn [clients target]
                               (when (and awareness awareness-protocol room (not @closed?))
                                 (let [^js upd (.encodeAwarenessUpdate awareness-protocol awareness (clj->js clients))]
                                   (send-frame! :awareness upd target))))
        send-local-awareness! (fn [target]
                                (when (and awareness awareness-protocol room)
                                  (let [cid (.-clientID awareness)]
                                    (when (.has (.getStates awareness) cid)
                                      (broadcast-awareness! [cid] target)))))
        flush-fn (fn run-flush []
                   (let [res-ch (chan 1)]
                     (if (or (nil? mailbox) @closed?)
                       (do (put! res-ch {:ok true :flushed 0}) (close! res-ch) res-ch)
                       (if-not (compare-and-set! flush-in-flight? false true)
                         (do (swap! flush-waiters conj res-ch) res-ch)
                         (do
                           (a/go
                             (let [last-res (atom {:ok true :flushed 0})]
                               (try
                                 (loop []
                                   (when-let [t @batch-timer] (js/clearTimeout t) (reset! batch-timer nil))
                                   (let [batch @pending]
                                     (reset! pending [])
                                     (when (seq batch)
                                       (let [res (try
                                                   (let [body-cap (body-cap-for doc-id max-inline-bytes)
                                                         projected (+ @since-compact (count batch))
                                                         ^js merged (cond
                                                                      (= 1 (count batch)) (first batch)
                                                                      (fn? (.-mergeUpdates Y)) (.mergeUpdates Y (clj->js batch))
                                                                      :else nil)
                                                         compact? (or (nil? merged) (>= projected compact-every-updates) (> (.-length merged) body-cap))
                                                         dep-r (or (if compact?
                                                                     (a/<! (deposit-snapshot! {:mailbox mailbox :engine :yjs :doc-id doc-id
                                                                                               :snapshot (.encodeStateAsUpdate Y doc)
                                                                                               :max-inline-bytes max-inline-bytes
                                                                                               :max-segments max-snapshot-segments
                                                                                               :blob-store blob-store :seen seen}))
                                                                     (a/<! (mbx/deposit-bytes! mailbox (encode-frame {:engine :yjs :kind :mailbox-delta :doc-id doc-id :body (u8->vec merged)}))))
                                                                   {:error "mailbox deposit channel closed unexpectedly"})]
                                                     (if (:error dep-r)
                                                       (do (swap! pending #(into batch %)) dep-r)
                                                       (do (reset! flush-retries 0)
                                                           (if compact?
                                                             (reset! since-compact 0)
                                                             (do (reset! since-compact projected)
                                                                 (seen-add! seen (namespaced-digest-key "mbx:" merged))))
                                                           dep-r)))
                                                   (catch :default e
                                                     (swap! pending #(into batch %))
                                                     {:error (or (.-message e) (str e))}))]
                                         (reset! last-res (or res {:error "mailbox flush returned nil"})))))
                                   (when (and (not @closed?) (not (:error @last-res)) (seq @pending))
                                     (recur)))
                                 (finally
                                   (reset! flush-in-flight? false)
                                   (let [ws @flush-waiters
                                         out (or @last-res {:error "mailbox flush returned nil"})]
                                     (reset! flush-waiters [])
                                     (put! res-ch out)
                                     (close! res-ch)
                                     (doseq [w ws]
                                       (put! w out)
                                       (close! w)))))))
                           res-ch)))))
        schedule-flush! (fn sched
                          ([] (sched batch-interval-ms))
                          ([delay-ms]
                           (when (and mailbox (not @batch-timer) (not @closed?))
                             (let [t (js/setTimeout
                                      (fn []
                                        (reset! batch-timer nil)
                                        (a/go
                                          (let [r (a/<! (flush-fn))]
                                            (when (and (:error r) (not @closed?) (seq @pending) (< @flush-retries 5))
                                              (let [attempt @flush-retries]
                                                (swap! flush-retries inc)
                                                (sched (min 60000 (* batch-interval-ms (bit-shift-left 1 (min (inc attempt) 8))))))))))
                                      delay-ms)]
                               (when (.-unref t) (.unref t))
                               (reset! batch-timer t)))))
        sync-mbx-fn (fn []
                      (a/go
                        (if (or (nil? mailbox) @closed? (not (compare-and-set! sync-in-flight? false true)))
                          {:applied 0}
                          (try
                            (let [res (a/<! (mbx/poll! mailbox))
                                  msgs (or (:messages res) (:partial res))]
                              (cond
                                @closed? {:applied 0}
                                (and (:error res) (empty? msgs)) res
                                :else
                                (loop [ms msgs applied 0]
                                  (if (or @closed? (not (seq ms)))
                                    (if (and (zero? applied) (:error res))
                                      {:error (:error res)}
                                      {:applied applied})
                                    (let [m (first ms)
                                          frame (safe-parse-ap2c m :yjs doc-id)
                                          applied'
                                          (if-not frame
                                            applied
                                            (case (:kind frame)
                                              (:mailbox-delta :mailbox-snapshot-inline)
                                              (let [d (namespaced-digest-key "mbx:" (:body-u8 frame))]
                                                (if (seen-has? seen d)
                                                  applied
                                                  (try
                                                    (.applyUpdate Y doc (:body-u8 frame) origin-token)
                                                    (seen-add! seen d)
                                                    (inc applied)
                                                    (catch :default _ applied))))
                                              :mailbox-snapshot-segment
                                              (if-let [full (reassembler-push! reassembler (:body-u8 frame))]
                                                (let [d (namespaced-digest-key "mbx:" full)]
                                                  (if (seen-has? seen d)
                                                    applied
                                                    (try
                                                      (.applyUpdate Y doc full origin-token)
                                                      (seen-add! seen d)
                                                      (inc applied)
                                                      (catch :default _ applied))))
                                                applied)
                                              :mailbox-snapshot-blob-ref
                                              (if-not blob-store
                                                applied
                                                (if-let [raw-desc (parse-blob-descriptor (:body-u8 frame))]
                                                  (let [desc (if allow-wire-blob-urls? raw-desc (dissoc raw-desc :url))
                                                        cid-d (namespaced-digest-key "blob-ok:" (.encode text-encoder (:cid desc)))
                                                        bad-d (namespaced-digest-key "blob-bad:" (.encode text-encoder (str (:cid desc) ":" (:merkle_root desc))))]
                                                    (if (or (seen-has? seen cid-d) (seen-has? seen bad-d))
                                                      applied
                                                      (let [got (let [p (try ((:get! blob-store) desc)
                                                                             (catch :default e nil))]
                                                                  (if p
                                                                    (a/<! (await-value p (blob-transfer-timeout-ms (or (:size desc) (get desc "size") 0))))
                                                                    {:error "blob fetch threw"}))]
                                                        (if (or @closed? (:error got) (nil? (:ok got)))
                                                          applied
                                                          (let [^js full (try (->u8 (:ok got)) (catch :default _ nil))]
                                                            (if (and full (verify-blob-bytes? desc full))
                                                              (let [d (namespaced-digest-key "mbx:" full)]
                                                                (if (seen-has? seen d)
                                                                  applied
                                                                  (try
                                                                    (.applyUpdate Y doc full origin-token)
                                                                    (seen-add! seen d)
                                                                    (seen-add! seen cid-d)
                                                                    (inc applied)
                                                                    (catch :default _ applied))))
                                                              (do (seen-add! seen bad-d) applied)))))))
                                                  applied))
                                              applied))]
                                      (recur (rest ms) applied'))))))
                            (catch :default e
                              {:error (or (.-message e) (str e))})
                            (finally
                              (reset! sync-in-flight? false))))))
        on-doc-update (fn [^js update origin]
                        (when (and (not @closed?) (not (identical? origin origin-token)))
                          (when room
                            (seen-add! seen (namespaced-digest-key "live:" update))
                            (send-frame! :live-update update nil))
                          (when mailbox
                            (reset! flush-retries 0)
                            (swap! pending conj (.slice update))
                            (schedule-flush!))))
        on-aw-update (fn [^js changes origin]
                       (when (and (not @closed?) awareness awareness-protocol (not (identical? origin origin-token)))
                         (when-not (and (string? origin) (contains? @peer-aw origin))
                           (let [changed (concat (array-seq (.-added changes))
                                                 (array-seq (.-updated changes))
                                                 (array-seq (.-removed changes)))]
                             (when (seq changed) (broadcast-awareness! (vec changed) nil))))))
        on-room-ev (fn [ev]
                     (when-not @closed?
                       (case (:type ev)
                         :peer-verified
                         (do (send-frame! :sync-step1 (.encodeStateVector Y doc) (:peer-id ev))
                             (send-local-awareness! (:peer-id ev)))
                         :peer-left
                         (let [pid (:peer-id ev)
                               cids (get @peer-aw pid)]
                           (when (and (seq cids) awareness awareness-protocol (fn? (.-removeAwarenessStates awareness-protocol)))
                             (.removeAwarenessStates awareness-protocol awareness (clj->js (vec cids)) origin-token))
                           (doseq [cid cids]
                             (when (= pid (get @aw-owners cid))
                               (swap! aw-owners dissoc cid)))
                           (swap! peer-aw dissoc pid)
                           (swap! step1-cooldown dissoc pid))
                         :binary
                         (when (ap2c-frame? (:data ev))
                           (when-let [frame (decode-frame-u8 (:data ev))]
                             (when (and (= :yjs (:engine frame))
                                        (= doc-id (:doc-id frame))
                                        (or (nil? (:target-peer frame)) (= (:target-peer frame) (room/peer-id room))))
                               (case (:kind frame)
                                 :sync-step1
                                 (when (= (:target-peer frame) (room/peer-id room))
                                   (let [now (js/Date.now)
                                         prev (get @step1-cooldown (:from ev))]
                                     (when (or (nil? prev) (>= (- now prev) sync-step1-cooldown-ms))
                                       (swap! step1-cooldown assoc (:from ev) now)
                                       (let [diff (.encodeStateAsUpdate Y doc (:body-u8 frame))]
                                         (send-frame! :sync-step2 diff (:from ev))))))
                                 :sync-step2
                                 (try
                                   (.applyUpdate Y doc (:body-u8 frame) origin-token)
                                   (seen-add! seen (namespaced-digest-key "live:" (:body-u8 frame)))
                                   (catch :default _ nil))
                                 :live-update
                                 (let [d (namespaced-digest-key "live:" (:body-u8 frame))]
                                   (when-not (seen-has? seen d)
                                     (try
                                       (.applyUpdate Y doc (:body-u8 frame) origin-token)
                                       (seen-add! seen d)
                                       (catch :default _ nil))))
                                 :awareness
                                 (when (and awareness awareness-protocol)
                                   (when-let [filtered (filter-awareness-update (:body-u8 frame) (:from ev) (.-clientID awareness) aw-owners peer-aw)]
                                     (try (.applyAwarenessUpdate awareness-protocol awareness filtered (:from ev))
                                          (catch :default _ nil))))
                                 nil))))
                         nil)))
        unsub (when room (room/subscribe! room on-room-ev))]
    (.on doc "update" on-doc-update)
    (when (and awareness awareness-protocol)
      (.on awareness "update" on-aw-update))
    (when (and room sync-on-start?)
      (doseq [pid (room/verified-peers room)]
        (send-frame! :sync-step1 (.encodeStateVector Y doc) pid)
        (send-local-awareness! pid)))
    (when (and mailbox poll-interval-ms (pos? poll-interval-ms))
      (let [t (js/setInterval (fn [] (when (and (not @closed?) (not @sync-in-flight?)) (sync-mbx-fn))) poll-interval-ms)]
        (when (.-unref t) (.unref t))
        (reset! poll-timer t)))
    {:doc-id doc-id
     :engine :yjs
     :events events
     :flush-mailbox! flush-fn
     :sync-mailbox! sync-mbx-fn
     :close! (fn []
               (when (compare-and-set! closed? false true)
                 (when-let [t @batch-timer] (js/clearTimeout t))
                 (when-let [t @poll-timer] (js/clearInterval t))
                 (.off doc "update" on-doc-update)
                 (when (and awareness awareness-protocol)
                   (.off awareness "update" on-aw-update))
                 (when unsub (unsub))
                 (reset! peer-aw {})
                 (reset! aw-owners {})
                 (reset! step1-cooldown {})
                 (close! events)))}))

;; ---------------------------------------------------------------------------
;; Automerge provider
;; ---------------------------------------------------------------------------

(defn- am-heads-key [^js am doc]
  (when (fn? (.-getHeads am))
    (try (str/join "," (array-seq (.getHeads am doc))) (catch :default _ nil))))

(defn connect-automerge!
  "Binds an Automerge doc to an AP2P room and/or mailbox."
  [{:keys [^js Automerge doc room mailbox doc-id blob-store allow-wire-blob-urls?
           batch-interval-ms max-inline-bytes compact-every-updates max-snapshot-segments
           poll-interval-ms sync-on-start?]
    :or {doc-id "default"
         allow-wire-blob-urls? false
         batch-interval-ms default-batch-interval-ms
         max-inline-bytes default-max-inline-bytes
         compact-every-updates default-compact-every
         max-snapshot-segments default-max-segments
         sync-on-start? true}}]
  (validate-doc-id doc-id)
  (validate-pos-int batch-interval-ms "batch-interval-ms" nil)
  (validate-pos-int max-inline-bytes "max-inline-bytes" nil)
  (validate-pos-int compact-every-updates "compact-every-updates" nil)
  (validate-pos-int max-snapshot-segments "max-snapshot-segments" max-segments-hard)
  (when poll-interval-ms (validate-pos-int poll-interval-ms "poll-interval-ms" nil))
  (let [doc-atom (atom doc)
        seen (make-seen)
        reassembler (make-reassembler max-snapshot-segments)
        sync-states (atom {})
        remote-aw (atom {})
        local-aw (atom ::none)
        pending (atom [])
        since-compact (atom 0)
        batch-timer (atom nil)
        poll-timer (atom nil)
        closed? (atom false)
        sync-in-flight? (atom false)
        flush-in-flight? (atom false)
        flush-waiters (atom [])
        flush-retries (atom 0)
        events (chan (a/dropping-buffer 256))
        send-frame! (fn [kind body target]
                      (when (and room (not @closed?))
                        (room/send-bytes! room (encode-frame {:engine :automerge :kind kind :doc-id doc-id :target-peer target :body body}))))
        step-peer! (fn [peer-id]
                     (when (and room (not @closed?))
                       (let [st (or (get @sync-states peer-id) (.initSyncState Automerge))
                             res (.generateSyncMessage Automerge @doc-atom st)
                             next-st (aget res 0)
                             ^js msg (aget res 1)]
                         (swap! sync-states assoc peer-id next-st)
                         (when (and msg (pos? (.-length msg)))
                           (send-frame! :sync-step1 msg peer-id)))))
        sync-peers! (fn []
                      (when (and room (not @closed?))
                        (doseq [pid (room/verified-peers room)]
                          (step-peer! pid))))
        send-aw! (fn [state target]
                   (when (and room (not @closed?))
                     (send-frame! :awareness (.encode text-encoder (.stringify js/JSON (clj->js state))) target)))
        flush-fn (fn run-flush []
                   (let [res-ch (chan 1)]
                     (if (or (nil? mailbox) @closed?)
                       (do (put! res-ch {:ok true :flushed 0}) (close! res-ch) res-ch)
                       (if-not (compare-and-set! flush-in-flight? false true)
                         (do (swap! flush-waiters conj res-ch) res-ch)
                         (do
                           (a/go
                             (let [last-res (atom {:ok true :flushed 0})]
                               (try
                                 (loop []
                                   (when-let [t @batch-timer] (js/clearTimeout t) (reset! batch-timer nil))
                                   (let [batch @pending]
                                     (reset! pending [])
                                     (when (seq batch)
                                       (let [res (try
                                                   (let [body-cap (body-cap-for doc-id max-inline-bytes)
                                                         projected (+ @since-compact (count batch))
                                                         ^js single (when (= 1 (count batch)) (first batch))
                                                         compact? (or (nil? single) (>= projected compact-every-updates) (> (.-length single) body-cap))
                                                         dep-r (or (if compact?
                                                                     (a/<! (deposit-snapshot! {:mailbox mailbox :engine :automerge :doc-id doc-id
                                                                                               :snapshot (.save Automerge @doc-atom)
                                                                                               :max-inline-bytes max-inline-bytes
                                                                                               :max-segments max-snapshot-segments
                                                                                               :blob-store blob-store :seen seen}))
                                                                     (a/<! (mbx/deposit-bytes! mailbox (encode-frame {:engine :automerge :kind :mailbox-delta :doc-id doc-id :body (u8->vec single)}))))
                                                                   {:error "mailbox deposit channel closed unexpectedly"})]
                                                     (if (:error dep-r)
                                                       (do (swap! pending #(into batch %)) dep-r)
                                                       (do (reset! flush-retries 0)
                                                           (if compact?
                                                             (reset! since-compact 0)
                                                             (do (reset! since-compact projected)
                                                                 (seen-add! seen (namespaced-digest-key "mbx:" single))))
                                                           dep-r)))
                                                   (catch :default e
                                                     (swap! pending #(into batch %))
                                                     {:error (or (.-message e) (str e))}))]
                                         (reset! last-res (or res {:error "mailbox flush returned nil"})))))
                                   (when (and (not @closed?) (not (:error @last-res)) (seq @pending))
                                     (recur)))
                                 (finally
                                   (reset! flush-in-flight? false)
                                   (let [ws @flush-waiters
                                         out (or @last-res {:error "mailbox flush returned nil"})]
                                     (reset! flush-waiters [])
                                     (put! res-ch out)
                                     (close! res-ch)
                                     (doseq [w ws]
                                       (put! w out)
                                       (close! w)))))))
                           res-ch)))))
        schedule-flush! (fn sched
                          ([] (sched batch-interval-ms))
                          ([delay-ms]
                           (when (and mailbox (not @batch-timer) (not @closed?))
                             (let [t (js/setTimeout
                                      (fn []
                                        (reset! batch-timer nil)
                                        (a/go
                                          (let [r (a/<! (flush-fn))]
                                            (when (and (:error r) (not @closed?) (seq @pending) (< @flush-retries 5))
                                              (let [attempt @flush-retries]
                                                (swap! flush-retries inc)
                                                (sched (min 60000 (* batch-interval-ms (bit-shift-left 1 (min (inc attempt) 8))))))))))
                                      delay-ms)]
                               (when (.-unref t) (.unref t))
                               (reset! batch-timer t)))))
        update-doc! (fn [next-doc]
                      (when-not @closed?
                        (reset! doc-atom next-doc)
                        (a/offer! events {:type :change :doc next-doc :source :local})
                        (sync-peers!)
                        (when mailbox
                          (let [^js inc (if (fn? (.-saveIncremental Automerge))
                                          (.saveIncremental Automerge next-doc)
                                          (.save Automerge next-doc))]
                            (when (pos? (.-length inc))
                              (reset! flush-retries 0)
                              (swap! pending conj (.slice inc))
                              (schedule-flush!))))))
        sync-mbx-fn (fn []
                      (a/go
                        (if (or (nil? mailbox) @closed? (not (compare-and-set! sync-in-flight? false true)))
                          {:applied 0}
                          (try
                            (let [res (a/<! (mbx/poll! mailbox))
                                  msgs (or (:messages res) (:partial res))]
                              (cond
                                @closed? {:applied 0}
                                (and (:error res) (empty? msgs)) res
                                :else
                                (let [applied
                                      (loop [ms msgs cnt 0]
                                        (if (or @closed? (not (seq ms)))
                                          cnt
                                          (let [m (first ms)
                                                frame (safe-parse-ap2c m :automerge doc-id)
                                                resolved
                                                (when frame
                                                  (case (:kind frame)
                                                    (:mailbox-delta :mailbox-snapshot-inline)
                                                    (let [d (namespaced-digest-key "mbx:" (:body-u8 frame))]
                                                      (when-not (seen-has? seen d)
                                                        {:payload (:body-u8 frame) :digest d}))
                                                    :mailbox-snapshot-segment
                                                    (when-let [full (reassembler-push! reassembler (:body-u8 frame))]
                                                      (let [d (namespaced-digest-key "mbx:" full)]
                                                        (when-not (seen-has? seen d)
                                                          {:payload full :digest d})))
                                                    :mailbox-snapshot-blob-ref
                                                    (when blob-store
                                                      (when-let [raw-desc (parse-blob-descriptor (:body-u8 frame))]
                                                        (let [desc (if allow-wire-blob-urls? raw-desc (dissoc raw-desc :url))
                                                              cid-d (namespaced-digest-key "blob-ok:" (.encode text-encoder (:cid desc)))
                                                              bad-d (namespaced-digest-key "blob-bad:" (.encode text-encoder (str (:cid desc) ":" (:merkle_root desc))))]
                                                          (when-not (or (seen-has? seen cid-d) (seen-has? seen bad-d))
                                                            (let [got (let [p (try ((:get! blob-store) desc)
                                                                                   (catch :default _ nil))]
                                                                        (if p
                                                                          (a/<! (await-value p (blob-transfer-timeout-ms (or (:size desc) (get desc "size") 0))))
                                                                          {:error "blob fetch threw"}))]
                                                              (when (and (not @closed?) (not (:error got)) (:ok got))
                                                                (let [^js full (try (->u8 (:ok got)) (catch :default _ nil))]
                                                                  (if (and full (verify-blob-bytes? desc full))
                                                                    (let [d (namespaced-digest-key "mbx:" full)]
                                                                      (when-not (seen-has? seen d)
                                                                        {:payload full :digest d :cid-d cid-d}))
                                                                    (do (seen-add! seen bad-d) nil)))))))))
                                                    nil))
                                                cnt' (if resolved
                                                       (try
                                                         (let [nd (.loadIncremental Automerge @doc-atom (:payload resolved))]
                                                           (reset! doc-atom nd)
                                                           (seen-add! seen (:digest resolved))
                                                           (when (:cid-d resolved) (seen-add! seen (:cid-d resolved)))
                                                           (a/offer! events {:type :change :doc nd :source :mailbox})
                                                           (inc cnt))
                                                         (catch :default _ cnt))
                                                       cnt)]
                                            (recur (rest ms) cnt'))))]
                                  (if (and (zero? applied) (:error res))
                                    {:error (:error res)}
                                    (do (when (and (pos? applied) (not @closed?)) (sync-peers!))
                                        {:applied applied})))))
                            (catch :default e
                              {:error (or (.-message e) (str e))})
                            (finally
                              (reset! sync-in-flight? false))))))
        on-room-ev (fn [ev]
                     (when-not @closed?
                       (case (:type ev)
                         :peer-verified
                         (do (swap! sync-states assoc (:peer-id ev) (.initSyncState Automerge))
                             (step-peer! (:peer-id ev))
                             (when (not= @local-aw ::none) (send-aw! @local-aw (:peer-id ev))))
                         :peer-left
                         (do (swap! sync-states dissoc (:peer-id ev))
                             (swap! remote-aw dissoc (:peer-id ev))
                             (a/offer! events {:type :awareness :peer-id (:peer-id ev) :state nil}))
                         :binary
                         (when (ap2c-frame? (:data ev))
                           (when-let [frame (decode-frame-u8 (:data ev))]
                             (when (and (= :automerge (:engine frame))
                                        (= doc-id (:doc-id frame))
                                        (or (nil? (:target-peer frame)) (= (:target-peer frame) (room/peer-id room))))
                               (case (:kind frame)
                                 :sync-step1
                                 (when (= (:target-peer frame) (room/peer-id room))
                                   (let [prev-heads (am-heads-key Automerge @doc-atom)
                                         prev-doc @doc-atom
                                         st (or (get @sync-states (:from ev)) (.initSyncState Automerge))
                                         res (try (.receiveSyncMessage Automerge @doc-atom st (:body-u8 frame))
                                                  (catch :default _ nil))]
                                     (when res
                                       (let [nd (aget res 0)
                                             nst (aget res 1)
                                             next-heads (am-heads-key Automerge nd)]
                                         (reset! doc-atom nd)
                                         (swap! sync-states assoc (:from ev) nst)
                                         (if (or (and (some? prev-heads) (not= prev-heads next-heads))
                                                 (and (nil? prev-heads) (not (identical? nd prev-doc))))
                                           (do (a/offer! events {:type :change :doc nd :source :room})
                                               (sync-peers!))
                                           (step-peer! (:from ev)))))))
                                 :awareness
                                 (try
                                   (let [state (js->clj (.parse js/JSON (.decode text-decoder (:body-u8 frame))) :keywordize-keys true)]
                                     (if (nil? state)
                                       (swap! remote-aw dissoc (:from ev))
                                       (swap! remote-aw assoc (:from ev) state))
                                     (a/offer! events {:type :awareness :peer-id (:from ev) :state state}))
                                   (catch :default _ nil))
                                 nil))))
                         nil)))
        unsub (when room (room/subscribe! room on-room-ev))]
    (when (and room sync-on-start?) (sync-peers!))
    (when (and mailbox poll-interval-ms (pos? poll-interval-ms))
      (let [t (js/setInterval (fn [] (when (and (not @closed?) (not @sync-in-flight?)) (sync-mbx-fn))) poll-interval-ms)]
        (when (.-unref t) (.unref t))
        (reset! poll-timer t)))
    {:doc-id doc-id
     :engine :automerge
     :events events
     :doc (fn [] @doc-atom)
     :change! (fn [mutator]
                (let [nd (.change Automerge @doc-atom mutator)]
                  (update-doc! nd)
                  nd))
     :update-doc! update-doc!
     :set-awareness! (fn [state]
                       (reset! local-aw state)
                       (when room (send-aw! state nil)))
     :remote-awareness (fn [] @remote-aw)
     :sync-peers! sync-peers!
     :flush-mailbox! flush-fn
     :sync-mailbox! sync-mbx-fn
     :close! (fn []
               (when (compare-and-set! closed? false true)
                 (when-let [t @batch-timer] (js/clearTimeout t))
                 (when-let [t @poll-timer] (js/clearInterval t))
                 (when unsub (unsub))
                 (reset! sync-states {})
                 (reset! remote-aw {})
                 (close! events)))}))
