(ns ap2p.impl.custody
  "Internal anti-rollback custody helpers: Node 0600 keyfile + atomic writes,
   and browser WebCrypto non-extractable AES-GCM wrapping with Web Locks."
  (:require [clojure.core.async :as a :refer [chan put! close!]]
            [ap2p.impl.wasm :as w]))

(deftype CustodyHandle [state]
  IPrintWithWriter
  (-pr-writer [_ writer _]
    (-write writer "#<ap2p/custody <redacted>>"))
  Object
  (toString [_] "#<ap2p/custody <redacted>>")
  (toJSON [_] "<redacted>"))

(defn- custody-state [^CustodyHandle c]
  (.-state c))

(defn- sha256-hex [s]
  (let [crypto (js/require "node:crypto")]
    (.digest (.update (.createHash crypto "sha256") (str s) "utf8") "hex")))

(defn- unix? []
  (not= (.-platform js/process) "win32"))

(defn- check-file-safe! [^js fs path-str expected-dir?]
  (when (unix?)
    (let [^js st (.lstatSync fs path-str)
          mode (bit-and 0777 (.-mode st))]
      (when (.isSymbolicLink st)
        (throw (ex-info "custody path must not be a symlink" {:error :symlink})))
      (if expected-dir?
        (when-not (.isDirectory st)
          (throw (ex-info "custody dir must be a directory" {:error :not-dir})))
        (when-not (.isFile st)
          (throw (ex-info "custody path must be a regular file" {:error :not-file}))))
      (when-not (zero? (bit-and mode 0077))
        (throw (ex-info "custody permissions too permissive" {:error :bad-permissions})))
      (when (and (fn? (.-getuid js/process))
                 (not= (.-uid st) (.getuid js/process)))
        (throw (ex-info "custody owner mismatch" {:error :bad-owner}))))))

(defn- write-private-atomic! [^js fs ^js path ^js crypto target data]
  (let [parent (.dirname path target)
        suffix (.toString (.randomBytes crypto 16) "hex")
        tmp (.join path parent (str "." (.basename path target) "." suffix ".tmp"))
        fd (.openSync fs tmp "wx" 0600)
        committed? (atom false)]
    (try
      (.writeFileSync fs fd data)
      (when (unix?) (.fchmodSync fs fd 0600))
      (.fsyncSync fs fd)
      (.closeSync fs fd)
      (.renameSync fs tmp target)
      (reset! committed? true)
      (when (unix?)
        (try
          (let [dfd (.openSync fs parent "r")]
            (try (.fsyncSync fs dfd) (finally (.closeSync fs dfd))))
          (catch :default _ nil)))
      (finally
        (when-not @committed?
          (try (.closeSync fs fd) (catch :default _ nil))
          (try (.unlinkSync fs tmp) (catch :default _ nil)))))))

(defn- bind-guard-slot! [guard-h session-id]
  (let [cur (w/guard-slot guard-h)]
    (when (and (some? cur) (not= cur session-id))
      (throw (ex-info "guard slot mismatch" {:error :slot-mismatch})))
    (when (nil? cur)
      (w/guard-set-slot! guard-h session-id))))

(defn- make-slot-guard [expected-guard-h session-id]
  (let [cur (w/guard-slot expected-guard-h)]
    (when (and (some? cur) (not= cur session-id))
      (throw (ex-info "guard slot mismatch" {:error :slot-mismatch})))
    (let [info (w/guard-info expected-guard-h)
          g (if (and (some? (:generation info)) (some? (:save-token info)))
              (w/guard-with-expected (:generation info) (:save-token info))
              (w/guard-for-slot session-id))]
      (w/guard-set-slot! g session-id)
      g)))

(defn open-file-custody! [dir cfg-h]
  (let [fs (js/require "node:fs")
        path (js/require "node:path")
        crypto (js/require "node:crypto")
        prefix (:storage-prefix (w/config-info cfg-h))
        key-path (.join path dir (str (sha256-hex prefix) ".key"))]
    (.mkdirSync fs dir #js {:recursive true :mode 0700})
    (check-file-safe! fs dir true)
    (let [key-bytes (if (.existsSync fs key-path)
                      (do
                        (check-file-safe! fs key-path false)
                        (let [raw (.readFileSync fs key-path)]
                          (when-not (= 32 (.-length raw))
                            (throw (ex-info "keyfile must be 32 bytes" {:error :bad-keyfile})))
                          (w/u8->vec raw)))
                      (let [raw (.randomBytes crypto 32)]
                        (write-private-atomic! fs path crypto key-path raw)
                        (w/u8->vec raw)))]
      (CustodyHandle. {:kind :file :dir dir :cfg cfg-h :storage-key key-bytes}))))

(defn make-webcrypto-custody [cfg-h store-atom & [{:keys [locks]}]]
  (CustodyHandle. {:kind :webcrypto
                   :cfg cfg-h
                   :store (or store-atom (atom {}))
                   :locks locks
                   :mutexes (atom {})
                   :init-promise (atom nil)
                   :storage-key (atom nil)}))

(defn- with-wc-lock [st name f]
  (let [prefix (:storage-prefix (w/config-info (:cfg st)))
        lock-name (str prefix ":" name)
        lock-api (or (:locks st)
                     (when (and (exists? js/navigator) (.-locks js/navigator))
                       (fn [nm cb] (.request (.-locks js/navigator) nm cb))))]
    (if lock-api
      (lock-api lock-name f)
      (let [mutexes (:mutexes st)
            prev (get @mutexes lock-name (js/Promise.resolve))
            release (atom nil)
            next-p (js/Promise. (fn [res _] (reset! release res)))]
        (swap! mutexes assoc lock-name (.then prev (fn [_] next-p)))
        (-> prev
            (.then (fn [_] (f)))
            (.then (fn [v] (@release) v)
                   (fn [e] (@release) (throw e))))))))

(defn- ensure-wc-key-promise [st]
  (if-let [cached @(:storage-key st)]
    (js/Promise.resolve cached)
    (if-let [p @(:init-promise st)]
      p
      (let [p (with-wc-lock st "init"
                (fn []
                  (if-let [cached @(:storage-key st)]
                    (js/Promise.resolve cached)
                    (let [prefix (:storage-prefix (w/config-info (:cfg st)))
                          store (:store st)
                          subtle (.-subtle (.-crypto js/globalThis))
                          wrap-k-name (str prefix ":wrap_key")
                          wrapped-name (str prefix ":wrapped_storage_key")]
                      (-> (if-let [wk (get @store wrap-k-name)]
                            (js/Promise.resolve wk)
                            (-> (.generateKey subtle #js {:name "AES-GCM" :length 256} false #js ["encrypt" "decrypt"])
                                (.then (fn [k] (swap! store assoc wrap-k-name k) k))))
                          (.then (fn [wrap-key]
                                   (if-let [{:keys [iv wrapped]} (get @store wrapped-name)]
                                     (-> (.decrypt subtle #js {:name "AES-GCM" :iv (w/vec->u8 iv)} wrap-key (w/vec->u8 wrapped))
                                         (.then (fn [ab] (w/u8->vec (js/Uint8Array. ab)))))
                                     (let [raw (js/Uint8Array. 32)
                                           iv (js/Uint8Array. 12)]
                                       (.getRandomValues (.-crypto js/globalThis) raw)
                                       (.getRandomValues (.-crypto js/globalThis) iv)
                                       (-> (.encrypt subtle #js {:name "AES-GCM" :iv iv} wrap-key raw)
                                           (.then (fn [ab]
                                                    (swap! store assoc wrapped-name {:iv (w/u8->vec iv) :wrapped (w/u8->vec (js/Uint8Array. ab))})
                                                    (w/u8->vec raw))))))))
                          (.then (fn [k] (reset! (:storage-key st) k) k)))))))]
        (reset! (:init-promise st)
                (.catch p (fn [e] (reset! (:init-promise st) nil) (throw e))))
        @(:init-promise st)))))

(defn save-session! [custody-h session-id session-h guard-h]
  (let [ch (chan 1)
        custody (custody-state custody-h)]
    (case (:kind custody)
      :file
      (try
        (let [fs (js/require "node:fs")
              path (js/require "node:path")
              crypto (js/require "node:crypto")
              _ (bind-guard-slot! guard-h session-id)
              exported (w/session-export-sealed! session-h (:storage-key custody) guard-h)
              rec (w/json-str {"generation" (str (:generation exported))
                               "save_token_b64" (w/bytes->b64 (:save-token exported))
                               "blob_b64" (w/bytes->b64 (:blob exported))})
              target (.join path (:dir custody) (str (sha256-hex session-id) ".sealed"))]
          (write-private-atomic! fs path crypto target (js/Buffer.from rec "utf8"))
          (put! ch {:ok true :generation (:generation exported) :save-token (:save-token exported)}))
        (catch :default e
          (put! ch {:error (ex-message e)})))
      :webcrypto
      (-> (with-wc-lock custody (str "session:" session-id)
            (fn []
              (-> (ensure-wc-key-promise custody)
                  (.then (fn [key-bytes]
                           (let [prefix (:storage-prefix (w/config-info (:cfg custody)))
                                 store (:store custody)
                                 existing (get @store (str prefix ":session:" session-id))
                                 cur-gen (or (:generation (w/guard-info guard-h)) 0)]
                             (when (and existing (> (:generation existing) cur-gen))
                               (throw (ex-info "stored generation newer than guard" {:error :rollback})))
                             (bind-guard-slot! guard-h session-id)
                             (let [exported (w/session-export-sealed! session-h key-bytes guard-h)]
                               (swap! store assoc (str prefix ":session:" session-id) exported)
                               {:ok true :generation (:generation exported) :save-token (:save-token exported)})))))))
          (.then (fn [v] (put! ch v) (close! ch)))
          (.catch (fn [e] (put! ch {:error (or (.-message e) (str e))}) (close! ch)))))
    (when (= (:kind custody) :file) (close! ch))
    ch))

(defn load-session!
  ([custody-h session-id expected-guard-h]
   (load-session! custody-h session-id expected-guard-h nil))
  ([custody-h session-id expected-guard-h opts]
   (let [ch (chan 1)
         custody (custody-state custody-h)]
     (case (:kind custody)
       :file
       (try
         (let [fs (js/require "node:fs")
               path (js/require "node:path")
               target (.join path (:dir custody) (str (sha256-hex session-id) ".sealed"))
               _ (check-file-safe! fs target false)
               rec (w/parse-json-raw (.readFileSync fs target "utf8"))
               blob (w/b64->vec (get rec "blob_b64"))
               slot-g (make-slot-guard expected-guard-h session-id)]
           (try
             (put! ch (w/session-import-sealed (:cfg custody) (:storage-key custody) blob slot-g opts))
             (finally (w/close! slot-g))))
         (catch :default e
           (put! ch {:error (ex-message e)})))
       :webcrypto
       (-> (with-wc-lock custody (str "session:" session-id)
             (fn []
               (-> (ensure-wc-key-promise custody)
                   (.then (fn [key-bytes]
                            (let [prefix (:storage-prefix (w/config-info (:cfg custody)))
                                  rec (get @(:store custody) (str prefix ":session:" session-id))]
                              (when-not rec (throw (ex-info "missing session record" {:error :missing})))
                              (let [slot-g (make-slot-guard expected-guard-h session-id)]
                                (try
                                  (w/session-import-sealed (:cfg custody) key-bytes (:blob rec) slot-g opts)
                                  (finally (w/close! slot-g))))))))))
           (.then (fn [v] (put! ch v) (close! ch)))
           (.catch (fn [e] (put! ch {:error (or (.-message e) (str e))}) (close! ch)))))
     (when (= (:kind custody) :file) (close! ch))
     ch)))

(defn seal-and-save! [custody-h session-id session-h guard-h plaintext-bytes target-opts]
  (let [out (chan 1)
        custody (custody-state custody-h)]
    (if (= (:kind custody) :webcrypto)
      (-> (with-wc-lock custody (str "session:" session-id)
            (fn []
              (-> (ensure-wc-key-promise custody)
                  (.then (fn [key-bytes]
                           (let [prefix (:storage-prefix (w/config-info (:cfg custody)))
                                 store (:store custody)
                                 existing (get @store (str prefix ":session:" session-id))
                                 cur-gen (or (:generation (w/guard-info guard-h)) 0)]
                             (when (and existing (> (:generation existing) cur-gen))
                               (throw (ex-info "stored generation newer than guard" {:error :rollback})))
                             (bind-guard-slot! guard-h session-id)
                             (let [env (w/session-seal! session-h plaintext-bytes target-opts)
                                   exported (w/session-export-sealed! session-h key-bytes guard-h)]
                               (swap! store assoc (str prefix ":session:" session-id) exported)
                               {:envelope env :generation (:generation exported) :save-token (:save-token exported)})))))))
          (.then (fn [v] (put! out v) (close! out)))
          (.catch (fn [e] (put! out {:error (or (.-message e) (str e))}) (close! out))))
      (a/go
        (try
          (let [env (w/session-seal! session-h plaintext-bytes target-opts)
                sr (a/<! (save-session! custody-h session-id session-h guard-h))]
            (if (:error sr)
              (put! out sr)
              (put! out {:envelope env :generation (:generation sr) :save-token (:save-token sr)})))
          (catch :default e
            (put! out {:error (ex-message e)})))
        (close! out)))
    out))
