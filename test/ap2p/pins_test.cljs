(ns ap2p.pins-test
  (:require [cljs.test :refer [deftest is testing async]]
            [clojure.core.async :as a]
            [ap2p.impl.pins :as impl-pins]
            [ap2p.impl.wasm :as w]
            [ap2p.pins :as pins]))

(def ^:private fs (js/require "node:fs"))
(def ^:private path (js/require "node:path"))
(def ^:private http (js/require "node:http"))

(defn- from-hex [h] (w/hex->vec h))

(deftest blob-merkle-golden-vectors
  (let [local-vp (.join path "spec" "vectors" "blob-merkle.json")
        vp (if (.existsSync fs local-vp)
             local-vp
             (.resolve path js/__dirname "../../../spec/vectors/blob-merkle.json"))
        v (js->clj (.parse js/JSON (.readFileSync fs vp "utf8")))
        pt (from-hex (get v "plaintext_hex"))
        packed (w/pack-encrypted-blob-to-car pt (get v "key_b64url") (get v "chunk_size"))]
    (is (= (:descriptor packed) (get v "descriptor")))
    (is (= (count (:car-bytes packed)) (get v "car_len")))
    (is (= (w/unpack-and-decrypt-car (:car-bytes packed) (:descriptor-json packed) 67108864) pt))
    (is (true? (w/verify-blob-plaintext (:descriptor-json packed) pt)))
    (is (false? (w/verify-blob-plaintext (:descriptor-json packed) (vec (repeat (count pt) 0)))))
    (let [cid (w/cidv1-raw-from-bytes (w/utf8->vec "ap2p-merkle-vector"))]
      (is (= (w/vec->hex cid) (get v "sample_raw_cid_hex")))
      (is (= (w/cidv1-to-base32 cid) (get v "sample_raw_cid_base32")))
      (is (= (w/cidv1-from-base32 (get v "sample_raw_cid_base32")) cid)))
    (let [ct1 (w/b64->vec (get v "chunk_1_ct_b64"))
          proof1 (from-hex (get v "chunk_1_proof_hex"))
          root (w/b64url->vec (get v "merkle_root_b64url"))]
      (is (true? (w/verify-blob-merkle-proof ct1 proof1 root)))
      (is (false? (w/verify-blob-merkle-proof [1 2 3] proof1 root))))
    (let [f (w/decode-ap2f-frame (from-hex (get v "ap2f_sample_hex")))]
      (is (= (:kind f) 3))
      (is (= (:index f) 1))
      (is (= (:total f) 3))
      (is (= (:target-peer f) "0f1e2d3c4b5a69788796a5b4c3d2e1f0")))))

(defn- start-fake-pin-server [tok]
  (let [cars (atom {})
        blocks (atom {})
        corrupt-next? (atom false)
        srv (.createServer
             http
             (fn [^js req ^js res]
               (let [chunks (js/Array.)]
                 (.on req "data" #(.push chunks %))
                 (.on req "end"
                      (fn []
                        (let [body (.concat js/Buffer chunks)
                              url (.-url req)
                              method (.-method req)]
                          (cond
                            (= url "/pin-credentials")
                            (do (.writeHead res 200 #js {"Content-Type" "application/json"})
                                (.end res (.stringify js/JSON #js {"token" tok "ttl" 3600})))
                            (not= (aget (.-headers req) "authorization") (str "Bearer " tok))
                            (do (.writeHead res 401) (.end res "{}"))
                            (and (= method "POST") (= url "/pins/v1/car"))
                            (do (swap! cars assoc "root" body)
                                (.writeHead res 201) (.end res "{}"))
                            (and (= method "GET") (.startsWith url "/pins/v1/car/"))
                            (if-let [^js data (get @cars "root")]
                              (let [out (if (compare-and-set! corrupt-next? true false)
                                          (let [cp (.from js/Buffer data)]
                                            (aset cp (dec (.-length cp)) (bit-xor (aget cp (dec (.-length cp))) 0xff))
                                            cp)
                                          data)]
                                (.writeHead res 200 #js {"Content-Type" "application/vnd.ipld.car"})
                                (.end res out))
                              (do (.writeHead res 404) (.end res)))
                            (and (= method "PUT") (.startsWith url "/pins/v1/blocks/"))
                            (let [cid (subs url (count "/pins/v1/blocks/"))]
                              (swap! blocks assoc cid body)
                              (.writeHead res 201) (.end res "{}"))
                            (and (= method "GET") (.startsWith url "/pins/v1/blocks/"))
                            (if-let [data (get @blocks (subs url (count "/pins/v1/blocks/")))]
                              (do (.writeHead res 200 #js {"Content-Type" "application/octet-stream"})
                                  (.end res data))
                              (do (.writeHead res 404) (.end res)))
                            (and (= method "HEAD") (.startsWith url "/pins/v1/blocks/"))
                            (do (.writeHead res (if (contains? @blocks (subs url (count "/pins/v1/blocks/"))) 200 404))
                                (.end res))
                            (and (= method "DELETE") (.startsWith url "/pins/v1/pins/"))
                            (do (swap! cars dissoc "root") (.writeHead res 200) (.end res "{}"))
                            :else (do (.writeHead res 404) (.end res)))))))))]
    (js/Promise. (fn [resolve]
                   (.listen srv 0 "127.0.0.1"
                            #(resolve {:url (str "http://127.0.0.1:" (.-port (.address srv)))
                                       :corrupt-next! (fn [] (reset! corrupt-next? true))
                                       :close! (fn [] (js/Promise. (fn [r] (.close srv r))))}))))))

(deftest pin-client-failover-and-ap2f-resume
  (async done
    (a/go
      (let [s1 (a/<! (let [ch (a/chan 1)] (.then (start-fake-pin-server "t1") #(do (a/put! ch %) (a/close! ch))) ch))
            s2 (a/<! (let [ch (a/chan 1)] (.then (start-fake-pin-server "t2") #(do (a/put! ch %) (a/close! ch))) ch))]
        (try
          (let [client (pins/connect {:endpoints [{:base-url (:url s1)} {:base-url (:url s2)}]})
                data (vec (for [i (range 20000)] (bit-and (+ (* i 19) 5) 0xff)))
                put-r (a/<! (pins/put-blob! client data 4096))
                desc (:descriptor put-r)]
            (is (nil? (:error put-r)))
            (is (.startsWith (get desc "cid") "bafkrei"))
            ((:corrupt-next! s1))
            (let [got-r (a/<! (pins/get-blob! client desc))]
              (is (= (:data got-r) data)))
            (let [br (a/<! (pins/put-block! client (w/utf8->vec "blk")))]
              (is (true? (:exists (a/<! (pins/has-block! client (:cid br))))))
              (is (= (:data (a/<! (pins/get-block! client (:cid br)))) (w/utf8->vec "blk"))))
            (let [store (pins/pin-blob-store client 4096)
                  snap (vec (repeat 70000 0x42))
                  sd (a/<! ((:put! store) snap))]
              (is (= (a/<! ((:get! store) sd)) snap)))
            (is (nil? (:error (a/<! (pins/delete-pin! client (get desc "cid"))))))
            (is (thrown? js/Error (pins/connect {:base-url "http://abc.onion"})))

            ;; AP2F live transfer + resume + injection rejection
            (let [alice "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                  bob "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                  mallory "cccccccccccccccccccccccccccccccc"
                  sender (pins/make-sender bob data 4096 3)
                  recv (pins/make-receiver bob)
                  offer (pins/sender-offer-frame sender)
                  r0 (pins/receiver-handle-frame! recv alice offer)
                  win (pins/sender-handle-frame! sender bob (first (:replies r0)))
                  forged (update (vec (first win)) (dec (count (first win))) bit-xor 1)]
              (is (= 3 (count win)))
              (is (empty? (:replies (pins/receiver-handle-frame! recv alice forged))))
              (is (empty? (:replies (pins/receiver-handle-frame! recv mallory (first win)))))
              (pins/receiver-handle-frame! recv alice (first win))
              (let [resume (pins/receiver-resume-request recv (:transfer-id-hex sender))]
                (loop [q (vec (pins/sender-handle-frame! sender bob resume)) done-id nil]
                  (if (empty? q)
                    (do (is (= done-id (:transfer-id-hex sender)))
                        (let [got (pins/receiver-take-completed! recv (:transfer-id-hex sender))]
                          (is (= got data))
                          (is (true? (w/verify-blob-plaintext (.stringify js/JSON (clj->js (:descriptor sender))) got))))
                        (let [bad-offer (w/encode-ap2f-frame 0x01 (vec (repeat 16 0x77)) 0 1 bob (w/utf8->vec "null"))]
                          (is (empty? (:replies (pins/receiver-handle-frame! recv alice bad-offer)))))
                        (let [untargeted (w/encode-ap2f-frame 0x01 (vec (repeat 16 0x66)) 0 1 nil (w/utf8->vec "{}"))]
                          (is (empty? (:replies (pins/receiver-handle-frame! recv alice untargeted))))))
                    (let [rr (pins/receiver-handle-frame! recv alice (first q))
                          replies (mapcat #(pins/sender-handle-frame! sender bob %) (:replies rr))]
                      (recur (into (vec (rest q)) replies) (or (:completed-transfer-id rr) done-id))))))))
          (finally
            ((:close! s1))
            ((:close! s2))
            (done)))))))

(deftest pin-transfer-timeout-scaling
  (is (= 45000 (impl-pins/pin-transfer-timeout-ms 0)))
  (is (= 45000 (impl-pins/pin-transfer-timeout-ms 1)))
  (is (= 45000 (impl-pins/pin-transfer-timeout-ms -1)))
  (is (= 45000 (impl-pins/pin-transfer-timeout-ms (* 30 65536))))
  (is (= 46000 (impl-pins/pin-transfer-timeout-ms (inc (* 30 65536)))))
  (is (= 527000 (impl-pins/pin-transfer-timeout-ms (* 32 1024 1024))))
  (is (= 1039000 (impl-pins/pin-transfer-timeout-ms (* 64 1024 1024))))
  (is (= 45000 (impl-pins/pin-block-timeout-ms 0)))
  (is (= 79000 (impl-pins/pin-block-timeout-ms 65536))))
