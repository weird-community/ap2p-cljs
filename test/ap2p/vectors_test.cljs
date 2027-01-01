(ns ap2p.vectors-test
  "Verifies all 9 golden vector files in ../../spec/vectors/ through ap2p-cljs."
  (:require [cljs.test :refer [deftest is]]
            [clojure.string :as str]
            [ap2p.config :as cfg]
            [ap2p.identity :as id]
            [ap2p.invite :as inv]
            [ap2p.media :as media]
            [ap2p.session :as sess]
            [ap2p.impl.wasm :as w]))

(defn- load-vector [name]
  (let [fs (js/require "node:fs")
        path (js/require "node:path")
        local-p (.join path "spec" "vectors" name)
        p (if (.existsSync fs local-p)
            local-p
            (.join path ".." ".." "spec" "vectors" name))]
    (w/parse-json-raw (.readFileSync fs p "utf8"))))

(deftest pq-cryptokit-vectors
  (let [v (load-vector "pq-cryptokit.json")]
    (is (= (w/b64->vec (get v "xwing_pub"))
           (w/xwing-public (w/b64->vec (get v "xwing_seed")))))
    (is (= (w/b64->vec (get v "xwing_ss"))
           (w/xwing-decaps (w/b64->vec (get v "xwing_seed")) (w/b64->vec (get v "xwing_ct")))))
    (is (= (w/b64->vec (get v "mlkem1024_pub"))
           (w/mlkem1024-public (w/b64->vec (get v "mlkem1024_seed")))))
    (is (= (w/b64->vec (get v "mlkem1024_ss"))
           (w/mlkem1024-decaps (w/b64->vec (get v "mlkem1024_seed")) (w/b64->vec (get v "mlkem1024_ct")))))))

(deftest padding-vectors
  (let [v (load-vector "padding.json")]
    (doseq [c (get v "cases")]
      (is (= (get c "padded_len") (w/padded-length (get c "input_len"))))
      (when-let [hx (get c "sample_hex")]
        (let [data (mapv #(bit-and 0xff (+ 0x31 %)) (range (get c "input_len")))
              expected (w/hex->vec hx)]
          (is (= expected (w/pad data)))
          (is (= data (w/unpad expected))))))
    (doseq [n (get v "invalid_lengths")]
      (is (nil? (w/unpad (vec (repeat n 0x80))))))))

(deftest room-vectors-and-replay
  (let [v (load-vector "room.json")
        sec (id/secret-from-b64url (get v "secret_b64url"))
        peer-a (get v "peer_a")
        ids (doall
             (for [d (get v "derivations")]
               (let [c (cfg/namespace-config (get d "namespace"))
                     rid (w/derive-room-id sec c)]
                 (is (= (get d "room_id") rid))
                 (is (= (get d "pubsub_topic") (w/derive-pubsub-topic sec c)))
                 (is (= (get d "mailbox_room_id_static") (w/derive-mailbox-room-id sec c "static")))
                 (is (= (get d "k_sig_a_hex") (w/vec->hex (w/derive-sig-key sec c peer-a))))
                 (cfg/close! c)
                 rid)))]
    (is (= (count (get v "derivations")) (count (set ids))))
    (let [ctrl (get v "control")
          c (cfg/namespace-config (get ctrl "namespace"))
          k-sig (w/derive-sig-key sec c (get ctrl "from"))
          rw (w/make-replay-window)
          o1 (w/replay-open-control rw c (get ctrl "room_id") (get ctrl "from") (get ctrl "to") k-sig (get ctrl "hello_envelope") 32)
          dup (w/replay-open-control rw c (get ctrl "room_id") (get ctrl "from") (get ctrl "to") k-sig (get ctrl "hello_envelope") 32)
          o2 (w/replay-open-control rw c (get ctrl "room_id") (get ctrl "from") (get ctrl "to") k-sig (get ctrl "restart_envelope") 32)]
      (is (= (w/parse-json-raw (get ctrl "hello_plaintext")) (w/parse-json-raw o1)))
      (is (nil? dup))
      (is (= (w/parse-json-raw (get ctrl "restart_plaintext")) (w/parse-json-raw o2)))
      (w/close! rw)
      (cfg/close! c))
    (id/close! sec)))

(deftest sender-keys-vectors
  (let [v (load-vector "sender-keys.json")
        c (cfg/namespace-config (get v "namespace"))
        kem (w/kem-from-seed (w/b64url->vec (get v "receiver_rk_seed_b64url")))
        rx (w/unwrap-skey c (get v "room_id") (get v "from") (get v "to") kem (get v "skey"))
        late (w/unwrap-skey c (get v "room_id") (get v "from") (get v "to") kem (get v "late_skey"))]
    (is (some? rx))
    (is (= (get v "msg0_plaintext") (w/skey-open-json rx c (get v "room_id") (get v "from") (get v "msg0_envelope"))))
    (is (= (get v "msg3_plaintext") (w/skey-open-json rx c (get v "room_id") (get v "from") (get v "msg3_envelope"))))
    (is (= (get v "msg1_plaintext") (w/skey-open-json rx c (get v "room_id") (get v "from") (get v "msg1_envelope"))))
    (is (nil? (w/skey-open-json rx c (get v "room_id") (get v "from") (get v "msg1_envelope"))))
    (is (= (w/hex->vec (get v "bin_plaintext_hex"))
           (w/skey-open-binary rx c (get v "room_id") (get v "from") (w/hex->vec (get v "bin_envelope_hex")))))
    (is (nil? (w/skey-open-json late c (get v "room_id") (get v "from") (get v "msg0_envelope"))))
    (w/close! late)
    (w/close! rx)
    (w/close! kem)
    (cfg/close! c)))

(deftest mailbox-rotation-vectors
  (let [v (load-vector "mailbox-rotation.json")
        c (cfg/namespace-config (get v "namespace"))
        sec (id/secret-from-b64url (get v "secret_b64url"))
        bucket (get v "daily_bucket")
        daily-id (w/derive-mailbox-room-id sec c bucket)
        k-mbx (w/derive-mailbox-key sec c bucket)
        blob (w/seal-mailbox-blob c daily-id k-mbx (w/hex->vec (get v "iv_hex")) (get v "inner_json"))]
    (is (= bucket (w/mailbox-bucket-for-write (get v "midday_unix_s") "daily_utc" 3)))
    (is (= (get v "midday_read_buckets") (w/mailbox-buckets-for-read (get v "midday_unix_s") "daily_utc" 3)))
    (is (= (get v "midnight_read_buckets") (w/mailbox-buckets-for-read (get v "near_midnight_unix_s") "daily_utc" 2)))
    (is (= (get v "daily_mailbox_room_id") daily-id))
    (is (= (get v "static_mailbox_room_id") (w/derive-mailbox-room-id sec c "static")))
    (is (= (get v "blob_hex") (w/vec->hex blob)))
    (is (= (w/parse-json-raw (get v "inner_json"))
           (w/parse-json-raw (w/open-mailbox-blob c daily-id k-mbx blob 32))))
    (id/close! sec)
    (cfg/close! c)))

(deftest identity-vectors
  (let [v (load-vector "identity.json")
        c (cfg/namespace-config (get v "namespace"))
        ident (id/identity-from-b64url (get v "identity_seed_b64url") c)
        fp (id/fingerprint ident)
        assertion (get v "assertion")
        bad (update assertion "mldsa_sig" #(str "AAAA" (subs % 4)))
        sec (id/secret-from-b64url (get v "invite_secret_b64url"))]
    (is (= (get v "emoji64") (id/emoji-table)))
    (is (= (get v "fingerprint_hex") (:hex fp)))
    (is (= (get v "fingerprint_emoji") (:emoji fp)))
    (is (= (:hex fp) (:hex (id/verify-assertion c (get v "room_id") (get v "peer_id") (get v "rk_b64url") assertion))))
    (is (nil? (id/verify-assertion c (get v "room_id") (get v "peer_id") (get v "rk_b64url") bad)))
    (is (= (get v "invite_bare") (inv/encode-fragment sec)))
    (is (= (get v "invite_named_k") (inv/encode-fragment sec "k")))
    (let [parsed (inv/parse-fragment (get v "invite_named_k") "k")]
      (is (= (get v "invite_secret_b64url") (id/secret->b64url parsed)))
      (id/close! parsed))
    (id/close! sec)
    (id/close! ident)
    (cfg/close! c)))

(deftest chunking-vectors
  (let [v (load-vector "chunking.json")
        payload (mapv #(mod % 251) (range (get v "payload_len")))
        chunks (w/split-chunks (get v "enc") payload (get v "slice_size"))
        re (w/make-reassembler 8 (* 8 1024 1024) 60000)]
    (is (= (get v "chunk_count") (count chunks)))
    (is (= (get v "chunk0_id") (get (first chunks) "id")))
    (is (= (get v "chunk0_d_len") (count (get (first chunks) "d"))))
    (is (= (get v "last_chunk_i") (get (last chunks) "i")))
    (is (= :pending (:status (w/reassembler-push re 1000 (nth chunks 2)))))
    (is (= :duplicate (:status (w/reassembler-push re 1001 (nth chunks 2)))))
    (is (= :pending (:status (w/reassembler-push re 1002 (nth chunks 0)))))
    (let [done (w/reassembler-push re 1003 (nth chunks 1))]
      (is (= :complete (:status done)))
      (is (= (get v "chunk_id") (:id done)))
      (is (= payload (:payload done))))
    (is (= :pending (:status (w/reassembler-push re 1010 (nth chunks 0)))))
    (let [drop (w/reassembler-push re 1011 (assoc (nth chunks 0) "d" (w/bytes->b64 (w/utf8->vec "conflict"))))]
      (is (= :dropped (:status drop)))
      (is (= :conflict (:reason drop))))
    (w/close! re)))

(deftest ip-privacy-vectors
  (let [v (load-vector "ip-privacy.json")
        c (get v "candidates")
        sdp (get v "sdp")
        m (get v "mesh")
        members (get m "members")]
    (is (= (get c "host_v4_dropped") (nil? (w/scrub-ice "candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host" false))))
    (is (= (get c "srflx_v4_dropped") (nil? (w/scrub-ice "candidate:2 1 udp 1686052607 203.0.113.9 54322 typ srflx raddr 192.168.1.42 rport 54321" false))))
    (is (= (get c "relay_v4_out") (w/scrub-ice (get c "relay_v4_in") false)))
    (is (= (get c "relay_v6_out") (w/scrub-ice (get c "relay_v6_in") false)))
    (is (= (get sdp "sanitized_relay_only") (w/sanitize-sdp (get sdp "raw") false)))
    (is (= (get sdp "weak_hash_rejected") (nil? (w/sanitize-sdp (str/replace (get sdp "raw") "a=fingerprint:sha-256" "a=fingerprint:sha-1") false))))
    (is (= (get m "pair_0_1_allowed") (w/allows-direct-in-mesh (nth members 0) (nth members 1) members (get m "max_direct_peers"))))
    (is (= (get m "pair_0_2_allowed") (w/allows-direct-in-mesh (nth members 0) (nth members 2) members (get m "max_direct_peers"))))))

(deftest session-vectors-and-anti-rollback
  (let [v (load-vector "session.json")
        c (cfg/namespace-config (get v "namespace"))
        bob-b (sess/bundle-from-seeds (w/b64url->vec (get v "bob_kx_seed_b64url"))
                                      (w/b64url->vec (get v "bob_xw_seed_b64url"))
                                      (w/b64url->vec (get v "bob_mk_seed_b64url")))
        bob-bid (get-in v ["bob_public_bundle" "id"])
        start-env (w/b64->vec (get v "start_envelope_b64"))
        bad-start (update start-env 50 #(bit-xor % 0xff))
        accepted (sess/accept c bob-b start-env (get v "context") bob-bid)]
    (is (some? accepted))
    (is (nil? (sess/accept c bob-b bad-start (get v "context") bob-bid)))
    (is (= (get v "start_plaintext") (w/vec->utf8 (:plaintext accepted))))
    (let [bob (:session accepted)]
      (is (= (get v "session_hash_hex") (w/session-hash-hex bob)))
      (is (= (get v "safety_number_ana") (sess/safety-number-groups bob)))
      (sess/close! bob))
    (let [storage-key (mapv #(bit-and 0xff (+ 0xaa %)) (range 32))
          expected (sess/guard-with-expected (get v "sealed_state_gen") (w/hex->vec (get v "sealed_state_token_hex")))
          imp (sess/import-sealed c storage-key (w/hex->vec (get v "sealed_state_hex")) expected)
          ana (:session imp)
          ongoing (w/b64->vec (get v "ongoing_envelope_b64"))
          matched? (sess/matches-header-tag? ana ongoing)
          o1 (sess/open! ana ongoing)
          o2 (sess/open! ana ongoing)
          higher (sess/guard-with-expected (inc (get v "sealed_state_gen")) (w/hex->vec (get v "sealed_state_token_hex")))]
      (is (true? matched?))
      (is (= :opened (:status o1)))
      (is (= (get v "ongoing_plaintext") (w/vec->utf8 (:plaintext o1))))
      (is (= :again (:status o2)))
      (is (thrown? js/Error (sess/import-sealed c storage-key (w/hex->vec (get v "sealed_state_hex")) higher)))
      (sess/close! higher)
      (sess/close! (:guard imp))
      (sess/close! ana)
      (sess/close! expected))
    (sess/close! bob-b)
    (cfg/close! c)))

(deftest delegation-and-revocation-vectors
  (let [v (load-vector "delegation.json")
        c (cfg/namespace-config (get v "namespace"))
        now-s (get v "now_unix_s")
        expires-at (get v "expires_at")
        cert1 (get v "cert1")
        cert2 (get v "cert2")
        cert2-room (get v "cert2_room_only")
        rev1 (get v "revoke_device1")
        rev-floor (get v "revoke_floor_3")
        root-fp {:hex (get-in v ["root_fingerprint" "hex"])
                 :emoji (get-in v ["root_fingerprint" "emoji"])}
        dev1-hex (get-in v ["device1_fingerprint" "hex"])]
    (is (= (get v "pairing_safety_number")
           (id/pairing-safety-number c
                                     (w/b64url->vec (get v "root_ed_pub_b64url"))
                                     (w/b64url->vec (get v "root_mldsa_pub_b64url"))
                                     (get v "device1_link_request"))))
    (let [info (id/verify-delegation-cert c cert1 id/cap-room {:now-unix-s now-s})]
      (is (some? info))
      (is (= (:hex root-fp) (get-in info [:root :hex])))
      (is (= dev1-hex (get-in info [:device :hex]))))
    (is (nil? (id/verify-delegation-cert c cert1 id/cap-room {:now-unix-s expires-at})))
    (is (nil? (id/verify-delegation-cert c cert2-room id/cap-session {:now-unix-s now-s})))
    (is (= root-fp (id/verify-revocation-tombstone c rev1)))
    (let [store (id/make-revocation-store)]
      (is (true? (id/ingest-revocation! store c rev1)))
      (is (false? (id/ingest-revocation! store c rev1)))
      (is (true? (id/cert-revoked? store c cert1)))
      (is (false? (id/cert-revoked? store c cert2)))
      (is (true? (id/ingest-revocation! store c rev-floor)))
      (is (= 3 (id/min-valid-serial store (:hex root-fp))))
      (is (true? (id/cert-revoked? store c cert2)))
      (is (false? (id/ingest-revocation! store c rev1)))
      (let [bob-b (sess/bundle-from-seeds (w/b64url->vec (get v "bob_kx_seed_b64url"))
                                          (w/b64url->vec (get v "bob_xw_seed_b64url"))
                                          (w/b64url->vec (get v "bob_mk_seed_b64url")))
            bob-bid (get-in v ["bob_public_bundle" "id"])
            start-env (w/b64->vec (get v "session_start_envelope_b64"))
            accepted (sess/accept c bob-b start-env (get v "session_context") bob-bid {:now-unix-s now-s})]
        (is (some? accepted))
        (is (= "hello delegated" (w/vec->utf8 (:plaintext accepted))))
        (is (= (get v "session_safety_number") (sess/safety-number-groups (:session accepted))))
        (is (= root-fp (sess/peer-identity (:session accepted))))
        (is (= dev1-hex (get-in (sess/peer-delegation (:session accepted)) [:device :hex])))
        (is (nil? (sess/accept c bob-b start-env (get v "session_context") bob-bid {:now-unix-s now-s :revocations store})))
        (sess/close! (:session accepted))
        (sess/close! bob-b))
      (id/close! store))
    (let [opened (w/open-mailbox-blob c (get v "mailbox_room_id") (w/b64->vec (get v "mailbox_key_b64"))
                                      (w/hex->vec (get v "mailbox_revoke_blob_hex")) 32)]
      (is (some? opened))
      (is (= "revoke" (get (w/parse-json-raw opened) "kind"))))
    (cfg/close! c)))

(deftest sframe-media-vectors
  (let [v (load-vector "sframe-media.json")
        epoch (w/hex->vec (get v "epoch_hex"))
        large-kid (media/make-kid epoch 2 7)
        parts (media/split-kid large-kid)
        hdr-small (media/encode-header "0000000000000003" "0000000000000005")
        hdr-large (media/encode-header large-kid "0000000001000000")
        dec (media/decode-header hdr-large)]
    (is (= epoch (:epoch parts)))
    (is (= 2 (:ratchet-step parts)))
    (is (= 7 (:stream-slot parts)))
    (is (= (get v "header_small_hex") (w/vec->hex hdr-small)))
    (is (= (get v "header_large_hex") (w/vec->hex hdr-large)))
    (is (some? dec))
    (is (= large-kid (:kid-hex dec)))
    (is (= "0000000001000000" (:ctr-hex dec)))
    (is (nil? (media/decode-header [0x80 0x03])))
    (is (nil? (media/decode-header [0x90 0x00 0x08])))
    (is (nil? (media/decode-header [0x08 0x05])))
    (is (nil? (media/decode-header [0x09 0x00 0x08])))
    (is (= 12 (count (get v "peer_safety_number"))))
    (is (= 12 (count (get v "group_safety_number"))))))
