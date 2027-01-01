(ns ap2p.adaptive-test
  (:require [cljs.test :refer [deftest is async]]
            [clojure.core.async :as a]
            [ap2p.config :as config]
            [ap2p.impl.wasm :as w]
            [ap2p.mailbox :as mbx]
            [ap2p.pins :as pins]))

(def ^:private http (js/require "node:http"))
(def ^:private b32-alpha "abcdefghijklmnopqrstuvwxyz234567")

(defn- enc-varint [n]
  (loop [v n out []]
    (let [b (bit-and v 0x7f)
          nv (unsigned-bit-shift-right v 7)]
      (if (zero? nv) (conj out b) (recur nv (conj out (bit-or b 0x80)))))))

(defn- dec-varint [^js buf off-atom]
  (loop [val 0 shift 1]
    (let [b (aget buf @off-atom)
          _ (swap! off-atom inc)
          nv (+ val (* (bit-and b 0x7f) shift))]
      (if (zero? (bit-and b 0x80)) nv (recur nv (* shift 128))))))

(defn- b32-enc [^js bytes]
  (loop [i 0 bits 0 val 0 out "b"]
    (if (< i (.-length bytes))
      (let [v (bit-or (bit-shift-left val 8) (aget bytes i))
            b (+ bits 8)]
        (let [[nv nb no] (loop [v v b b o out]
                           (if (>= b 5)
                             (recur v (- b 5) (str o (.charAt b32-alpha (bit-and (unsigned-bit-shift-right v (- b 5)) 31))))
                             [v b o]))]
          (recur (inc i) nb nv no)))
      (if (pos? bits)
        (str out (.charAt b32-alpha (bit-and (bit-shift-left val (- 5 bits)) 31)))
        out))))

(defn- b32-dec [s]
  (let [raw (if (.startsWith s "b") (subs s 1) s)]
    (loop [i 0 bits 0 val 0 out []]
      (if (< i (.-length raw))
        (let [idx (.indexOf b32-alpha (.charAt raw i))
              v (bit-or (bit-shift-left val 5) idx)
              b (+ bits 5)]
          (let [[nb no] (loop [b b o out]
                          (if (>= b 8)
                            (recur (- b 8) (conj o (bit-and (unsigned-bit-shift-right v (- b 8)) 0xff)))
                            [b o]))]
            (recur (inc i) nb v no)))
        (js/Buffer.from (clj->js out))))))

(defn- pack-car [root-cid blks]
  (let [hdr (js/Buffer.concat #js [(js/Buffer.from #js [0xa2 0x65 0x72 0x6f 0x6f 0x74 0x73 0x81 0xd8 42 0x58 37 0x00])
                                   (b32-dec root-cid)
                                   (js/Buffer.from #js [0x67 0x76 0x65 0x72 0x73 0x69 0x6f 0x6e 0x01])])
        parts (js/Array. (js/Buffer.from (clj->js (enc-varint (.-length hdr)))) hdr)]
    (doseq [{:keys [cid data]} blks]
      (let [cb (b32-dec cid)]
        (.push parts (js/Buffer.from (clj->js (enc-varint (+ (.-length cb) (.-length data))))))
        (.push parts cb)
        (.push parts data)))
    (js/Buffer.concat parts)))

(defn- unpack-car [^js buf]
  (let [off (atom 0)
        hlen (dec-varint buf off)
        hdr (.subarray buf @off (+ @off hlen))
        root (b32-enc (.subarray hdr 13 49))]
    (swap! off + hlen)
    (loop [bs []]
      (if (>= @off (.-length buf))
        {:root root :blocks bs}
        (let [slen (dec-varint buf off)
              cid (b32-enc (.subarray buf @off (+ @off 36)))
              data (js/Buffer.from (.subarray buf (+ @off 36) (+ @off slen)))]
          (swap! off + slen)
          (recur (conj bs {:cid cid :data data})))))))

(deftest adaptive-pins-cross-mode-fallback-and-repair
  (async done
    (let [pins-map (atom {})
          state (atom {:force-car-post nil :force-car-get nil :force-409 false
                       :drop-missing-once false :tamper-cid nil
                       :head-probes 0 :car-posts 0 :car-gets 0 :commits 0})
          blk-store (atom {})
          srv2 (.createServer
                  http
                  (fn [^js req ^js res]
                    (let [chunks #js []]
                      (.on req "data" #(.push chunks %))
                      (.on req "end"
                           (fn []
                             (let [body (js/Buffer.concat chunks)
                                   m (.-method req)
                                   u (or (.-url req) "/")]
                               (cond
                                 (and (= m "POST") (= u "/pins/v1/car"))
                                 (do
                                   (swap! state update :car-posts inc)
                                   (if-let [code (:force-car-post @state)]
                                     (do (.writeHead res code #js {"Content-Type" "application/json"})
                                         (.end res "{\"error\":\"car_too_large\"}"))
                                     (let [{:keys [root blocks]} (unpack-car body)]
                                       (doseq [{:keys [cid data]} blocks]
                                         (swap! blk-store assoc cid data))
                                       (swap! pins-map assoc root (mapv :cid blocks))
                                       (.writeHead res 201 #js {"Content-Type" "application/json"})
                                       (.end res (.stringify js/JSON #js {"cid" root})))))

                                 (and (= m "GET") (.startsWith u "/pins/v1/car/"))
                                 (do
                                   (swap! state update :car-gets inc)
                                   (if-let [code (:force-car-get @state)]
                                     (do (.writeHead res code #js {"Content-Type" "application/json"})
                                         (.end res "{\"error\":\"car_too_large\"}"))
                                     (let [cid (subs u (count "/pins/v1/car/"))
                                           refs (get @pins-map cid)]
                                       (if-not refs
                                         (do (.writeHead res 404) (.end res))
                                         (let [car (pack-car cid (mapv (fn [c] {:cid c :data (get @blk-store c)}) refs))]
                                           (.writeHead res 200 #js {"Content-Type" "application/vnd.ipld.car"})
                                           (.end res car))))))

                                 (and (= m "HEAD") (.startsWith u "/pins/v1/blocks/"))
                                 (do
                                   (swap! state update :head-probes inc)
                                   (let [cid (subs u (count "/pins/v1/blocks/"))]
                                     (.writeHead res (if (contains? @blk-store cid) 200 404))
                                     (.end res)))

                                 (and (= m "PUT") (.startsWith u "/pins/v1/blocks/"))
                                 (let [cid (subs u (count "/pins/v1/blocks/"))]
                                   (swap! blk-store assoc cid body)
                                   (.writeHead res 201 #js {"Content-Type" "application/json"})
                                   (.end res (.stringify js/JSON #js {"cid" cid})))

                                 (and (= m "GET") (.startsWith u "/pins/v1/blocks/"))
                                 (let [cid (subs u (count "/pins/v1/blocks/"))
                                       d (get @blk-store cid)]
                                   (if-not d
                                     (do (.writeHead res 404) (.end res))
                                     (let [out (js/Buffer.from d)]
                                       (when (and (:tamper-cid @state) (= cid (:tamper-cid @state)))
                                         (aset out (dec (.-length out)) (bit-xor (aget out (dec (.-length out))) 1)))
                                       (.writeHead res 200 #js {"Content-Type" "application/octet-stream"})
                                       (.end res out))))

                                 (and (= m "POST") (.startsWith u "/pins/v1/pins/"))
                                 (do
                                   (swap! state update :commits inc)
                                   (cond
                                     (:force-409 @state)
                                     (do (.writeHead res 409 #js {"Content-Type" "application/json"})
                                         (.end res "{\"error\":\"pin_exists\"}"))
                                     :else
                                     (let [cid (subs u (count "/pins/v1/pins/"))
                                           parsed (js->clj (.parse js/JSON (.toString body "utf8")))
                                           chks (get parsed "chunks")]
                                       (if (:drop-missing-once @state)
                                         (do (swap! state assoc :drop-missing-once false)
                                             (swap! blk-store dissoc (first chks))
                                             (.writeHead res 400 #js {"Content-Type" "application/json"})
                                             (.end res (.stringify js/JSON #js {"error" "missing_blocks" "missing" #js [(first chks)]})))
                                         (let [missing (vec (remove #(contains? @blk-store %) chks))]
                                           (if (seq missing)
                                             (do (.writeHead res 400 #js {"Content-Type" "application/json"})
                                                 (.end res (.stringify js/JSON #js {"error" "missing_blocks" "missing" (clj->js missing)})))
                                             (do (swap! blk-store assoc cid body)
                                                 (swap! pins-map assoc cid (into [cid] (distinct chks)))
                                                 (.writeHead res 201 #js {"Content-Type" "application/json"})
                                                 (.end res (.stringify js/JSON #js {"cid" cid "deduped" false})))))))))

                                 :else (do (.writeHead res 404) (.end res)))))))))]
        (.listen srv2 0 "127.0.0.1"
                 (fn []
                   (let [port (.-port (.address srv2))
                         client (pins/connect {:base-url (str "http://127.0.0.1:" port) :token "tok"})
                         payload (mapv #(mod % 251) (range 20000))]
                     (a/go
                       (try
                         (let [r1 (a/<! (pins/put-blob! client payload 4096))
                               _ (is (some? (:descriptor r1)))
                               g1 (a/<! (pins/get-blob! client (:descriptor r1)))
                               _ (is (= payload (:data g1)))
                               _ (is (= 1 (:car-posts @state)))
                               _ (is (= 1 (:car-gets @state)))

                               r2 (a/<! (pins/put-blob-chunked! client payload {:chunk-size 4096}))
                               _ (is (some? (:descriptor r2)))
                               g2-car (a/<! (pins/get-blob! client (:descriptor r2)))
                               _ (is (= payload (:data g2-car)))
                               g1-ch (a/<! (pins/get-blob-chunked! client (:descriptor r1)))
                               _ (is (= payload (:data g1-ch)))
                               _ (is (>= (:commits @state) 1))

                               _ (swap! state assoc :force-car-post 413 :force-car-get 413 :drop-missing-once true)
                               r3 (a/<! (pins/put-blob! client payload 4096))
                               _ (is (some? (:descriptor r3)))
                               g3 (a/<! (pins/get-blob! client (:descriptor r3)))
                               _ (is (= payload (:data g3)))
                               _ (is (pos? (:head-probes @state)))

                               _ (swap! state assoc :force-409 true)
                               r4 (a/<! (pins/put-blob-chunked! client payload {:chunk-size 4096}))
                               _ (is (some? (:error r4)))
                               _ (is (= 409 (:status r4)))

                               _ (swap! state assoc :force-409 false :tamper-cid (second (get @pins-map (get (:descriptor r1) "cid"))))
                               g-bad (a/<! (pins/get-blob-chunked! client (:descriptor r1)))
                               _ (is (some? (:error g-bad)))])
                         (finally
                           (.close srv2)
                           (done))))))))))

(deftest mailbox-adaptive-poll-limit-fallback
  (async done
    (let [msgs (atom [])
          limits-seen (atom [])
          srv (.createServer
               http
               (fn [^js req ^js res]
                 (let [chunks #js []]
                   (.on req "data" #(.push chunks %))
                   (.on req "end"
                        (fn []
                          (let [body (js/Buffer.concat chunks)
                                m (.-method req)]
                            (cond
                              (= m "POST")
                              (let [s (str (inc (count @msgs)))]
                                (swap! msgs conj {"seq" s "payload" (.toString body "base64")})
                                (.writeHead res 201 #js {"Content-Type" "application/json"})
                                (.end res (.stringify js/JSON #js {"seq" s})))
                              (= m "GET")
                              (let [u (js/URL. (or (.-url req) "/") "http://127.0.0.1")
                                    after (js/parseInt (or (.get (.-searchParams u) "after") "0") 10)
                                    lim (js/parseInt (or (.get (.-searchParams u) "limit") "50") 10)]
                                (swap! limits-seen conj lim)
                                (if (> lim 5)
                                  (js/setTimeout
                                   (fn []
                                     (when-not (.-destroyed res)
                                       (.writeHead res 200 #js {"Content-Type" "application/json"})
                                       (.end res "{\"messages\":[],\"has_more\":false}")))
                                   350)
                                  (let [filtered (vec (filter #(> (js/parseInt (get % "seq") 10) after) @msgs))
                                        page (vec (take lim filtered))
                                        more? (> (count filtered) lim)]
                                    (.writeHead res 200 #js {"Content-Type" "application/json"})
                                    (.end res (.stringify js/JSON (clj->js {"oldest_seq" (or (get (first @msgs) "seq") "0")
                                                                            "messages" page
                                                                            "has_more" more?})))))))))))))]
      (.listen srv 0 "127.0.0.1"
               (fn []
                 (let [port (.-port (.address srv))
                       cfg (config/namespace-config "app-a")
                       sec (w/secret-from-bytes (vec (repeat 32 7)))
                       mb (mbx/connect {:base-url (str "http://127.0.0.1:" port)
                                        :config cfg
                                        :secret sec
                                        :token "tok"
                                        :rotation {:mode :daily-utc :lookback-days 0}
                                        :poll-timeout-ms 120})]
                   (a/go
                     (try
                       (doseq [i (range 7)]
                         (let [dr (a/<! (mbx/deposit! mb {"n" i}))]
                           (is (nil? (:error dr)))))
                       (let [pr (a/<! (mbx/poll! mb))]
                         (is (nil? (:error pr)))
                         (is (= 7 (count (:messages pr))))
                         (is (= 50 (first @limits-seen)))
                         (is (every? #(= 5 %) (rest @limits-seen))))
                       (finally
                         (mbx/close! mb)
                         (.close srv)
                         (done))))))))))
