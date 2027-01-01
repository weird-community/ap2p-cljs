(ns ap2p.impl.media
  "Internal Web Worker SFrame transform controller and room-bound media session."
  (:require [clojure.string :as str]
            [ap2p.impl.wasm :as w]))

(def ^:private ap2m-magic [0x41 0x50 0x32 0x4d])

(defn make-kid [epoch-bytes ratchet-step stream-slot]
  (w/sframe-make-kid epoch-bytes ratchet-step stream-slot))

(defn split-kid [kid-hex]
  (w/sframe-split-kid kid-hex))

(defn encode-header [kid-hex ctr-hex]
  (w/sframe-encode-header kid-hex ctr-hex))

(defn decode-header [bytes]
  (w/sframe-decode-header bytes))

(defn media-key-epoch [mk] (w/media-key-epoch mk))
(defn media-key-gen [mk] (w/media-key-gen mk))
(defn media-key-sender [mk] (w/media-key-sender mk))
(defn media-key-derive-step [mk step slot] (w/media-key-derive-step mk step slot))

(defn make-sender [mk slot] (w/make-sframe-sender mk slot))
(defn sender-active? [tx] (w/sframe-sender-active? tx))
(defn sender-install-epoch! [tx mk] (w/sframe-sender-install! tx mk))
(defn sender-ratchet! [tx] (w/sframe-sender-ratchet! tx))
(defn sender-kid [tx] (w/sframe-sender-kid tx))
(defn sender-step [tx] (w/sframe-sender-step tx))
(defn sender-ctr [tx] (w/sframe-sender-ctr tx))
(defn sender-clear! [tx] (w/sframe-sender-clear! tx))
(defn sender-seal [tx frame meta prefix-len] (w/sframe-sender-seal tx frame meta prefix-len))

(defn make-receiver [peer-id] (w/make-sframe-receiver peer-id))
(defn receiver-install-epoch!
  ([rx mk purge-prior?] (w/sframe-receiver-install! rx mk (js/Date.now) purge-prior?))
  ([rx mk now-ms purge-prior?] (w/sframe-receiver-install! rx mk now-ms purge-prior?)))
(defn receiver-purge-prior! [rx] (w/sframe-receiver-purge-prior! rx))
(defn receiver-clear! [rx] (w/sframe-receiver-clear! rx))
(defn receiver-open
  ([rx frame meta prefix-len] (w/sframe-receiver-open rx (js/Date.now) frame meta prefix-len))
  ([rx frame meta prefix-len now-ms] (w/sframe-receiver-open rx now-ms frame meta prefix-len)))

(defn close! [h]
  (if (and (map? h) (fn? (:close! h)))
    ((:close! h))
    (w/close! h)))

(def ^:private worker-script
  (str
   "\"use strict\";\n"
   "const MAX_PREFIX=32,MAX_FRAME=4194304,MAX_STEP=16777215,MAX_SKIP=32,MAX_STEPS=4,MAX_SLOTS=8,REPLAY_WIN=512n,GRACE_MS=5000,GRACE_FRAMES=256,AUTO_RATCHET=1n<<32n;\n"
   "function ev(v,b){if(v<8n)return[0,Number(v)];let t=v,p=[];while(t>0n){p.unshift(Number(t&0xffn));t>>=8n;}for(const x of p)b.push(x);return[1,p.length-1];}\n"
   "function eh(kid,ctr){const t=[],a=ev(kid,t),b=ev(ctr,t),o=new Uint8Array(1+t.length);o[0]=(a[0]<<7)|(a[1]<<4)|(b[0]<<3)|b[1];for(let i=0;i<t.length;i++)o[i+1]=t[i];return o;}\n"
   "function dh(buf){if(buf.length<1)return null;const b0=buf[0],x=(b0>>7)&1,k=(b0>>4)&7,y=(b0>>3)&1,c=b0&7;let p=1,kid,ctr;if(!x)kid=BigInt(k);else{const l=k+1;if(p+l>buf.length||buf[p]===0)return null;kid=0n;for(let i=0;i<l;i++)kid=(kid<<8n)|BigInt(buf[p+i]);if(kid<8n)return null;p+=l;}if(!y)ctr=BigInt(c);else{const l=c+1;if(p+l>buf.length||buf[p]===0)return null;ctr=0n;for(let i=0;i<l;i++)ctr=(ctr<<8n)|BigInt(buf[p+i]);if(ctr<8n)return null;p+=l;}return{kid,ctr,len:p};}\n"
   "function mn(s,c){const n=new Uint8Array(12);n.set(s,0);let v=c;for(let i=11;i>=4;i--){n[i]^=Number(v&0xffn);v>>=8n;}return n;}\n"
   "function cb(ps){let l=0;for(const p of ps)l+=p.length;const o=new Uint8Array(l);let d=0;for(const p of ps){o.set(p,d);d+=p.length;}return o;}\n"
   "function baad(h,m,px,pl){return pl===0?cb([h,m]):cb([h,m,px,new Uint8Array([pl])]);}\n"
   "class RW{constructor(){this.m=null;this.b=0n;}chk(c){if(this.m===null||c>this.m)return true;const d=this.m-c;return d<REPLAY_WIN&&((this.b>>d)&1n)===0n;}com(c){if(this.m===null){this.m=c;this.b=1n;}else if(c>this.m){const s=c-this.m;this.b=s>=REPLAY_WIN?1n:(((this.b<<s)|1n)&((1n<<REPLAY_WIN)-1n));this.m=c;}else{const d=this.m-c;if(d<REPLAY_WIN)this.b|=1n<<d;}}}\n"
   "const senders=new Map(),receivers=new Map(),waiters=new Map();let seq=1,closed=false,pp=null;\n"
   "function out(m){if(pp)pp.postMessage(m);else self.postMessage(m);}\n"
   "function reqKeys(pid,ep,fs,ts,slot){if(waiters.size>=16)return Promise.resolve(null);const id=seq++;return new Promise(r=>{const t=setTimeout(()=>{waiters.delete(id);r(null);},2000);waiters.set(id,{r,t});out({op:'need_keys',reqId:id,peerId:pid,epochHex:ep,fromStep:fs,toStep:ts,slot});});}\n"
   "async function enc(raw,slot,plen,meta){if(closed)return null;const s=senders.get(slot);if(!s||!s.key)return null;const inp=new Uint8Array(raw);if(inp.length>MAX_FRAME||plen<0||plen>MAX_PREFIX||(plen>0&&inp.length<=plen))return null;if(s.ctr>=AUTO_RATCHET){out({op:'need_ratchet',streamSlot:slot,nextStep:s.step+1});return null;}const ctr=s.ctr;s.ctr+=1n;const h=eh(BigInt('0x'+s.kidHex),ctr),px=inp.subarray(0,plen),pl=inp.subarray(plen),aad=baad(h,meta,px,plen);try{const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:mn(s.salt,ctr),additionalData:aad},s.key,pl));return cb([px,h,ct]);}catch{return null;}}\n"
   "async function openEp(es,step,slot,ctr,aad,ct,pid){if(step>MAX_STEP)return null;const sl=es.slots.get(slot);let fs=0;if(sl){if(step<=sl.head){const w=sl.steps.find(x=>x.step===step);if(!w||!w.rw.chk(ctr))return null;try{const pt=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:mn(w.salt,ctr),additionalData:aad},w.key,ct));if(!w.rw.chk(ctr))return null;w.rw.com(ctr);return pt;}catch{return null;}}if(step-sl.head>MAX_SKIP)return null;fs=Math.max(sl.head+1,step-(MAX_STEPS-1));}else{if(es.slots.size>=MAX_SLOTS||step>MAX_SKIP)return null;fs=Math.max(0,step-(MAX_STEPS-1));}const k=await reqKeys(pid,es.ep,fs,step,slot);if(!k||k.ep!==es.ep||!k.keys||!k.keys.length)return null;const tgt=k.keys.find(x=>x.step===step);if(!tgt)return null;try{const pt=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:mn(tgt.salt,ctr),additionalData:aad},tgt.key,ct));let ts=es.slots.get(slot);if(!ts){if(es.slots.size>=MAX_SLOTS)return null;ts={head:step,steps:[]};es.slots.set(slot,ts);}for(const it of k.keys){if(it.step===step)continue;if(!ts.steps.find(x=>x.step===it.step))ts.steps.push({step:it.step,key:it.key,salt:it.salt,rw:new RW()});}let ex=ts.steps.find(x=>x.step===step);if(ex){if(!ex.rw.chk(ctr))return null;ex.rw.com(ctr);}else{const rw=new RW();rw.com(ctr);if(step>ts.head)ts.head=step;ts.steps.push({step,key:tgt.key,salt:tgt.salt,rw});}ts.steps.sort((a,b)=>a.step-b.step);while(ts.steps.length>MAX_STEPS)ts.steps.shift();return pt;}catch{return null;}}\n"
   "async function dec(raw,pid,plen,meta,now){if(closed)return null;const r=receivers.get(pid);if(!r)return null;if(r.prior&&(now>=r.prior.exp||r.prior.rem<=0))r.prior=null;const inp=new Uint8Array(raw);if(inp.length>MAX_FRAME+17+16||plen<0||plen>MAX_PREFIX||inp.length<=plen+16)return null;const px=inp.subarray(0,plen),rest=inp.subarray(plen),h=dh(rest);if(!h)return null;const hb=rest.subarray(0,h.len),ct=rest.subarray(h.len);if(ct.length<16||(plen>0&&ct.length===16)||plen+(ct.length-16)>MAX_FRAME)return null;const ep=(Number((h.kid>>32n)&0xffffffffn)>>>0).toString(16).padStart(8,'0'),step=Number((h.kid>>8n)&0xffffffn),slot=Number(h.kid&0xffn),aad=baad(hb,meta,px,plen);let pt=null;if(r.active&&r.active.ep===ep)pt=await openEp(r.active,step,slot,h.ctr,aad,ct,pid);else if(r.prior&&r.prior.st.ep===ep){const pr=r.prior;pt=await openEp(pr.st,step,slot,h.ctr,aad,ct,pid);if(pt!==null&&r.prior===pr&&--pr.rem<=0)r.prior=null;}return pt===null?null:cb([px,pt]);}\n"
   "function pipe(r,w,o){const ts=new TransformStream({async transform(f,c){try{const out=o.direction==='encrypt'?await enc(f.data,o.streamSlot||0,o.unencryptedPrefixBytes||0,new Uint8Array(0)):await dec(f.data,o.peerId||'',o.unencryptedPrefixBytes||0,new Uint8Array(0),Date.now());if(out!==null){const ab=new ArrayBuffer(out.byteLength);new Uint8Array(ab).set(out);f.data=ab;c.enqueue(f);}}catch{}}});r.pipeThrough(ts).pipeTo(w).catch(()=>{});}\n"
   "function onm(m){if(!m)return;if(m.op==='set_tx'){const c=senders.get(m.slot);if(c&&(m.gen<c.gen||(m.gen===c.gen&&m.step<=c.step)))return;senders.set(m.slot,{kidHex:m.kidHex,key:m.key,salt:new Uint8Array(m.salt),ep:m.ep,gen:m.gen,step:m.step,ctr:0n});}else if(m.op==='clr_tx'){const c=senders.get(m.slot);if(c)senders.set(m.slot,{kidHex:c.kidHex,key:null,salt:null,ep:c.ep,gen:c.gen,step:c.step,ctr:0n});}else if(m.op==='set_rx'){let r=receivers.get(m.pid);if(!r){r={active:null,prior:null,maxGen:0,ret:new Set()};receivers.set(m.pid,r);}if(m.gen<=r.maxGen||r.ret.has(m.ep))return;if(r.active){r.ret.add(r.active.ep);if(r.ret.size>32)r.ret.delete(r.ret.values().next().value);r.prior=m.purge?null:{st:r.active,exp:m.now+GRACE_MS,rem:GRACE_FRAMES};}else if(m.purge)r.prior=null;const st={ep:m.ep,slots:new Map()};for(const s of m.slots||[])st.slots.set(s.slot,{head:0,steps:[{step:0,key:s.key,salt:new Uint8Array(s.salt),rw:new RW()}]});r.active=st;r.maxGen=m.gen;}else if(m.op==='keys_reply'){const w=waiters.get(m.reqId);if(!w)return;clearTimeout(w.t);waiters.delete(m.reqId);w.r(m.ok&&Array.isArray(m.keys)?{ep:m.ep,keys:m.keys.map(x=>({step:x.step,key:x.key,salt:new Uint8Array(x.salt)}))}:null);}else if(m.op==='rm_peer'){if(m.purge)receivers.delete(m.pid);else{const r=receivers.get(m.pid);if(r)r.prior=null;}}else if(m.op==='purge_all'){for(const r of receivers.values())r.prior=null;}else if(m.op==='attach'){pipe(m.readable,m.writable,m.opts);}else if(m.op==='proc'){const meta=m.meta?new Uint8Array(m.meta):new Uint8Array(0);const p=m.dir==='encrypt'?enc(m.data,m.slot||0,m.plen||0,meta):dec(m.data,m.pid||'',m.plen||0,meta,m.now||Date.now());p.then(d=>out({op:'proc_res',reqId:m.reqId,ok:d!==null,data:d?Array.from(d):null}));}else if(m.op==='close'){closed=true;senders.clear();receivers.clear();for(const w of waiters.values()){clearTimeout(w.t);w.r(null);}waiters.clear();}}\n"
   "if(typeof self!=='undefined'&&typeof self.addEventListener==='function'){self.addEventListener('message',e=>onm(e.data));self.addEventListener('rtctransform',e=>pipe(e.transformer.readable,e.transformer.writable,e.transformer.options||{}));}else{const{parentPort}=require('node:worker_threads');pp=parentPort;pp.on('message',onm);}\n"))

(defn- bytes->hex4 [bs]
  (apply str (map (fn [b]
                    (let [h (.toString (bit-and b 0xff) 16)]
                      (if (= 1 (count h)) (str "0" h) h)))
                  (take 4 bs))))

(defn- import-non-extractable [raw-vec usage]
  (let [u8 (w/vec->u8 raw-vec)]
    (.then (.importKey (.-subtle js/crypto) "raw" u8 #js {:name "AES-GCM"} false #js [usage])
           (fn [k]
             (.fill u8 0)
             k)
           (fn [e]
             (.fill u8 0)
             (throw e)))))

(defn- spawn-worker! []
  (if (and (exists? js/Worker) (exists? js/Blob))
    (let [blob (js/Blob. #js [worker-script] #js {:type "text/javascript"})
          url (.createObjectURL js/URL blob)]
      (try
        (js/Worker. url)
        (finally
          (.revokeObjectURL js/URL url))))
    (let [wt (js/require "node:worker_threads")
          W (.-Worker wt)]
      (W. worker-script #js {:eval true}))))

(defn create-transform-controller []
  (let [worker (spawn-worker!)
        tx-keys (atom {})
        tx-queues (atom {})
        rx-keys (atom {})
        rx-queues (atom {})
        rx-active (atom {})
        rx-seq (atom {})
        slots (atom #{0 1 2})
        waiters (atom {})
        req-id (atom 1)
        closed? (atom false)
        enqueue-tx-inner! (fn [slot f]
                            (let [prev (or (get @tx-queues slot) (js/Promise.resolve nil))
                                  next (.then prev f f)]
                              (swap! tx-queues assoc slot (.catch next (fn [_] nil)))
                              next))
        on-msg (fn [^js msg]
                 (when (and (not @closed?) msg)
                   (case (.-op msg)
                     "need_keys"
                     (let [rid (.-reqId msg)
                           pid (.-peerId msg)
                           ep (.-epochHex msg)
                           fs (.-fromStep msg)
                           ts (.-toStep msg)
                           slot (.-slot msg)
                           ek (get-in @rx-keys [pid ep])]
                       (if (or (nil? ek) (not (number? fs)) (not (number? ts)) (neg? fs) (< ts fs) (>= (- ts fs) 4) (> ts 16777215))
                         (.postMessage worker #js {:op "keys_reply" :reqId rid :ok false})
                         (let [ps (mapv (fn [st]
                                          (let [d (w/media-key-derive-step ek st slot)]
                                            (.then (import-non-extractable (:key d) "decrypt")
                                                   (fn [k] #js {:step st :key k :salt (w/vec->u8 (:salt d))}))))
                                        (range fs (inc ts)))]
                           (.then (js/Promise.all (clj->js ps))
                                  (fn [arr]
                                    (.postMessage worker #js {:op "keys_reply" :reqId rid :ok true :ep ep :keys arr}))
                                  (fn [_]
                                    (.postMessage worker #js {:op "keys_reply" :reqId rid :ok false}))))))
                     "need_ratchet"
                     (let [slot (.-streamSlot msg)
                           ns (.-nextStep msg)]
                       (enqueue-tx-inner!
                        slot
                        (fn []
                          (when-not @closed?
                            (when-let [entry (get @tx-keys slot)]
                              (let [d (w/media-key-derive-step (:epoch entry) ns slot)]
                                (-> (import-non-extractable (:key d) "encrypt")
                                    (.then (fn [k]
                                             (when (and (not @closed?) (identical? (get @tx-keys slot) entry))
                                               (swap! tx-keys assoc-in [slot :step] ns)
                                               (.postMessage worker #js {:op "set_tx" :slot slot :kidHex (:kid-hex d) :key k
                                                                         :salt (w/vec->u8 (:salt d))
                                                                         :ep (bytes->hex4 (w/media-key-epoch (:epoch entry)))
                                                                         :gen (w/media-key-gen (:epoch entry)) :step ns}))))
                                    (.catch (fn [_] nil)))))))))
                     "proc_res"
                     (let [rid (.-reqId msg)]
                       (when-let [{:keys [resolve timer]} (get @waiters rid)]
                         (js/clearTimeout timer)
                         (swap! waiters dissoc rid)
                         (resolve (when (.-ok msg) (vec (array-seq (.-data msg)))))))
                     nil)))]
    (if (fn? (.-addListener worker))
      (.addListener worker "message" on-msg)
      (set! (.-onmessage worker) (fn [^js ev] (on-msg (.-data ev)))))
    {:worker worker
     :tx-keys tx-keys
     :tx-queues tx-queues
     :rx-keys rx-keys
     :rx-queues rx-queues
     :rx-active rx-active
     :rx-seq rx-seq
     :slots slots
     :waiters waiters
     :req-id req-id
     :closed? closed?
     :close! (fn []
               (when (compare-and-set! closed? false true)
                 (doseq [[_ {:keys [epoch]}] @tx-keys] (try (w/close! epoch) (catch :default _ nil)))
                 (reset! tx-keys {})
                 (reset! tx-queues {})
                 (doseq [[_ m] @rx-keys [_ ek] m] (try (w/close! ek) (catch :default _ nil)))
                 (reset! rx-keys {})
                 (doseq [[_ {:keys [resolve timer]}] @waiters]
                   (js/clearTimeout timer)
                   (resolve nil))
                 (reset! waiters {})
                 (try (.postMessage worker #js {:op "close"}) (catch :default _ nil))
                 (try (.terminate worker) (catch :default _ nil))))}))

(defn- enqueue-tx! [ctrl slot f]
  (let [prev (or (get @(:tx-queues ctrl) slot) (js/Promise.resolve nil))
        next (.then prev f f)]
    (swap! (:tx-queues ctrl) assoc slot (.catch next (fn [_] nil)))
    next))

(defn set-sender-epoch! [ctrl slot ek]
  (enqueue-tx! ctrl slot
               (fn []
                 (if @(:closed? ctrl)
                   (do (try (w/close! ek) (catch :default _ nil))
                       (js/Promise.reject (js/Error. "MediaTransformController closed")))
                   (do
                     (swap! (:slots ctrl) conj slot)
                     (let [prev (get @(:tx-keys ctrl) slot)
                           ep-hex (bytes->hex4 (w/media-key-epoch ek))
                           gen (w/media-key-gen ek)]
                       (if (and prev (<= gen (or (:max-gen prev) 0)))
                         (do
                           (when-not (identical? (:epoch prev) ek) (try (w/close! ek) (catch :default _ nil)))
                           (js/Promise.resolve nil))
                         (let [d (w/media-key-derive-step ek 0 slot)]
                           (.then (import-non-extractable (:key d) "encrypt")
                                  (fn [k]
                                    (if @(:closed? ctrl)
                                      (try (w/close! ek) (catch :default _ nil))
                                      (do
                                        (when (and prev (not (identical? (:epoch prev) ek)))
                                          (try (w/close! (:epoch prev)) (catch :default _ nil)))
                                        (swap! (:tx-keys ctrl) assoc slot {:epoch ek :step 0 :max-gen gen})
                                        (.postMessage (:worker ctrl) #js {:op "set_tx" :slot slot :kidHex (:kid-hex d) :key k
                                                                          :salt (w/vec->u8 (:salt d)) :ep ep-hex :gen gen :step 0})))
                                    nil))))))))))

(defn ratchet-sender! [ctrl slot]
  (enqueue-tx! ctrl slot
               (fn []
                 (if @(:closed? ctrl)
                   (js/Promise.reject (js/Error. "MediaTransformController closed"))
                   (if-let [entry (get @(:tx-keys ctrl) slot)]
                     (let [ns (inc (:step entry))
                           d (w/media-key-derive-step (:epoch entry) ns slot)]
                       (.then (import-non-extractable (:key d) "encrypt")
                              (fn [k]
                                (when (and (not @(:closed? ctrl)) (identical? (get @(:tx-keys ctrl) slot) entry))
                                  (swap! (:tx-keys ctrl) assoc-in [slot :step] ns)
                                  (.postMessage (:worker ctrl) #js {:op "set_tx" :slot slot :kidHex (:kid-hex d) :key k
                                                                    :salt (w/vec->u8 (:salt d))
                                                                    :ep (bytes->hex4 (w/media-key-epoch (:epoch entry)))
                                                                    :gen (w/media-key-gen (:epoch entry)) :step ns}))
                                nil)))
                     (js/Promise.reject (js/Error. (str "no outbound media key for slot " slot))))))))

(defn clear-sender! [ctrl slot]
  (when-let [{:keys [epoch]} (get @(:tx-keys ctrl) slot)]
    (try (w/close! epoch) (catch :default _ nil))
    (swap! (:tx-keys ctrl) dissoc slot))
  (when-not @(:closed? ctrl)
    (.postMessage (:worker ctrl) #js {:op "clr_tx" :slot slot}))
  nil)

(defn- enqueue-rx! [ctrl pid f]
  (let [prev (or (get @(:rx-queues ctrl) pid) (js/Promise.resolve nil))
        next (.then prev f f)]
    (swap! (:rx-queues ctrl) assoc pid (.catch next (fn [_] nil)))
    next))

(defn set-receiver-epoch! [ctrl pid ek purge-prior?]
  (let [start-seq (get @(:rx-seq ctrl) pid 0)]
    (when (and purge-prior? (not @(:closed? ctrl)))
      (when-let [active (get @(:rx-active ctrl) pid)]
        (doseq [[ep old] (get @(:rx-keys ctrl) pid {})
                :when (not= ep active)]
          (try (w/close! old) (catch :default _ nil))
          (swap! (:rx-keys ctrl) update pid dissoc ep)))
      (.postMessage (:worker ctrl) #js {:op "rm_peer" :pid pid :purge false}))
    (enqueue-rx! ctrl pid
                 (fn []
                   (if (or @(:closed? ctrl) (not= start-seq (get @(:rx-seq ctrl) pid 0)))
                     (do (try (w/close! ek) (catch :default _ nil))
                         (js/Promise.resolve nil))
                     (let [ep-hex (bytes->hex4 (w/media-key-epoch ek))
                           gen (w/media-key-gen ek)
                           cur-map (get @(:rx-keys ctrl) pid {})
                           _ (when-let [existing (get cur-map ep-hex)]
                               (when-not (identical? existing ek)
                                 (try (w/close! existing) (catch :default _ nil))))
                           next-map (cond
                                      purge-prior? (do (doseq [[_ old] cur-map] (when-not (identical? old ek) (try (w/close! old) (catch :default _ nil))))
                                                       {ep-hex ek})
                                      (>= (count cur-map) 2) (let [oldest (first (keys cur-map))]
                                                               (when (and oldest (not= oldest ep-hex))
                                                                 (try (w/close! (get cur-map oldest)) (catch :default _ nil)))
                                                               (assoc (dissoc cur-map oldest) ep-hex ek))
                                      :else (assoc cur-map ep-hex ek))
                           _ (swap! (:rx-keys ctrl) assoc pid next-map)
                           _ (swap! (:rx-active ctrl) assoc pid ep-hex)
                           slot-ps (mapv (fn [s]
                                           (let [d (w/media-key-derive-step ek 0 s)]
                                             (.then (import-non-extractable (:key d) "decrypt")
                                                    (fn [k] #js {:slot s :key k :salt (w/vec->u8 (:salt d))}))))
                                         @(:slots ctrl))]
                       (.then (js/Promise.all (clj->js slot-ps))
                              (fn [arr]
                                (if (or @(:closed? ctrl) (not= start-seq (get @(:rx-seq ctrl) pid 0)))
                                  (do
                                    (when (identical? (get-in @(:rx-keys ctrl) [pid ep-hex]) ek)
                                      (swap! (:rx-keys ctrl) update pid dissoc ep-hex))
                                    (try (w/close! ek) (catch :default _ nil)))
                                  (.postMessage (:worker ctrl) #js {:op "set_rx" :pid pid :ep ep-hex :gen gen
                                                                    :purge (boolean purge-prior?) :now (js/Date.now) :slots arr}))
                                nil))))))))

(defn purge-all-priors! [ctrl]
  (let [active-map @(:rx-active ctrl)]
    (doseq [[pid m] @(:rx-keys ctrl)
            [ep ek] m
            :when (not= ep (get active-map pid))]
      (try (w/close! ek) (catch :default _ nil))
      (swap! (:rx-keys ctrl) update pid dissoc ep)))
  (when-not @(:closed? ctrl)
    (.postMessage (:worker ctrl) #js {:op "purge_all"}))
  nil)

(defn remove-peer! [ctrl pid purge-prior?]
  (swap! (:rx-seq ctrl) update pid (fnil inc 0))
  (swap! (:rx-active ctrl) dissoc pid)
  (when-let [m (get @(:rx-keys ctrl) pid)]
    (doseq [[_ ek] m] (try (w/close! ek) (catch :default _ nil)))
    (swap! (:rx-keys ctrl) dissoc pid))
  (when-not @(:closed? ctrl)
    (.postMessage (:worker ctrl) #js {:op "rm_peer" :pid pid :purge (boolean purge-prior?)})))

(defn process-frame-in-worker [ctrl direction bytes opts]
  (js/Promise.
   (fn [resolve]
     (if @(:closed? ctrl)
       (resolve nil)
       (let [rid (swap! (:req-id ctrl) inc)
             timer (js/setTimeout (fn []
                                    (swap! (:waiters ctrl) dissoc rid)
                                    (resolve nil))
                                  3000)
             u8 (w/vec->u8 bytes)
             ab (.slice (.-buffer u8) (.-byteOffset u8) (+ (.-byteOffset u8) (.-byteLength u8)))]
         (swap! (:waiters ctrl) assoc rid {:resolve resolve :timer timer})
         (.postMessage (:worker ctrl)
                       #js {:op "proc"
                            :reqId rid
                            :dir (name direction)
                            :data ab
                            :slot (or (:stream-slot opts) 0)
                            :pid (or (:peer-id opts) "")
                            :plen (or (:unencrypted-prefix-bytes opts) 0)
                            :meta (when (seq (:metadata opts)) (clj->js (:metadata opts)))
                            :now (or (:now-ms opts) (js/Date.now))}))))))

(defn- attach-proxy-pipe! [ctrl ^js readable ^js writable ^js o]
  (let [ts (js/TransformStream.
            #js {:transform (fn [^js frame ^js controller]
                              (if @(:closed? ctrl)
                                (js/Promise.resolve nil)
                                (.then (process-frame-in-worker ctrl
                                                                (keyword (.-direction o))
                                                                (vec (array-seq (js/Uint8Array. (.-data frame))))
                                                                {:stream-slot (.-streamSlot o)
                                                                 :peer-id (.-peerId o)
                                                                 :unencrypted-prefix-bytes (.-unencryptedPrefixBytes o)})
                                       (fn [out]
                                         (when out
                                           (let [ab (js/ArrayBuffer. (count out))]
                                             (.set (js/Uint8Array. ab) (w/vec->u8 out))
                                             (set! (.-data frame) ab)
                                             (.enqueue controller frame)))))))} )]
    (-> (.pipeThrough readable ts)
        (.pipeTo writable)
        (.catch (fn [_] nil)))))

(defn- attach-transform! [ctrl ^js target direction peer-id opts]
  (let [o #js {:direction direction
               :peerId (or peer-id "")
               :streamSlot (or (:stream-slot opts) 0)
               :unencryptedPrefixBytes (or (:unencrypted-prefix-bytes opts) 0)}]
    (cond
      (exists? js/RTCRtpScriptTransform)
      (set! (.-transform target) (js/RTCRtpScriptTransform. (:worker ctrl) o))

      (fn? (.-createEncodedStreams target))
      (let [^js st (.createEncodedStreams target)]
        (try
          (.postMessage (:worker ctrl)
                        #js {:op "attach" :readable (.-readable st) :writable (.-writable st) :opts o}
                        #js [(.-readable st) (.-writable st)])
          (catch :default _
            (attach-proxy-pipe! ctrl (.-readable st) (.-writable st) o))))

      :else
      (throw (js/Error. "WebRTC Encoded Transform is not supported")))))

(defn attach-sender-transform! [ctrl sender opts]
  (attach-transform! ctrl sender "encrypt" nil opts))

(defn attach-receiver-transform! [ctrl receiver peer-id opts]
  (attach-transform! ctrl receiver "decrypt" peer-id opts))

(defn- supported-transform? []
  (or (exists? js/RTCRtpScriptTransform)
      (and (exists? js/RTCRtpSender)
           (fn? (.-createEncodedStreams (.-prototype js/RTCRtpSender))))))

(defn- parse-track-specs [raw]
  (if (sequential? raw)
    (vec (keep (fn [item]
                 (when (map? item)
                   (let [s (get item "slot")
                         p (get item "prefix")
                         mid (get item "mid")]
                     (when (and (integer? s) (<= 0 s 255) (integer? p) (<= 0 p 32))
                       (cond-> {:slot s :prefix p}
                         (and (string? mid) (<= (count mid) 64)) (assoc :mid mid))))))
               (take 8 raw)))
    []))

(defn start-media-session! [room opts]
  (when (and (nil? (:pc-factory opts)) (not (supported-transform?)))
    (throw (js/Error. "WebRTC Encoded Transform API is unavailable")))
  ((:attach-media-session! room))
  (let [close-all-ref (atom nil)]
    (try
      (let [ctrl (create-transform-controller)
            self-pid (:peer-id room)
            slots (or (:slots opts) [0 1 2])
            ice-servers (or (:ice-servers opts) #js [])
            pc-factory (or (:pc-factory opts)
                           (fn [{:keys [ice-transport-policy encoded-insertable-streams?]}]
                             (let [cfg #js {:iceServers ice-servers
                                            :iceTransportPolicy ice-transport-policy}]
                               (when encoded-insertable-streams?
                                 (set! (.-encodedInsertableStreams cfg) true))
                               (js/RTCPeerConnection. cfg))))
            pcs (atom {})
            peer-queues (atom {})
            local-tracks (atom {})
            listeners (atom #{})
            closed? (atom false)
            emit! (fn [ev] (doseq [f @listeners] (try (f ev) (catch :default _ nil))))
            active-slots (fn [] (sort (into (set slots) (keys @local-tracks))))
            enqueue-peer! (fn [pid f]
                            (let [prev (or (get @peer-queues pid) (js/Promise.resolve nil))
                                  next (-> prev
                                           (.then f f)
                                           (.catch (fn [e]
                                                     (when-not @closed?
                                                       (emit! {:type :signal-error :peer-id pid :reason (str e)})))))]
                              (swap! peer-queues assoc pid next)
                              next))
            local-track-specs (fn [entry]
                                (let [ts (when (and entry (fn? (.-getTransceivers (:pc entry))))
                                           (try (array-seq (.getTransceivers (:pc entry))) (catch :default _ nil)))
                                      sm (when entry @(:senders-by-slot entry))]
                                  (mapv (fn [[s {:keys [prefix]}]]
                                          (let [sender (get sm s)
                                                t (when (and sender ts)
                                                    (first (filter #(identical? (.-sender ^js %) sender) ts)))
                                                mid (when t (.-mid ^js t))]
                                            (cond-> {"slot" s "prefix" prefix}
                                              (and (string? mid) (<= (count mid) 64)) (assoc "mid" mid))))
                                        @local-tracks)))
            close-peer! (fn [pid]
                          (when-let [{:keys [pc]} (get @pcs pid)]
                            (swap! pcs dissoc pid)
                            (try (.close pc) (catch :default _ nil))
                            (emit! {:type :peer-closed :peer-id pid})))
            unsub-ref (atom nil)
            close-all! (fn []
                         (when (compare-and-set! closed? false true)
                           (when-let [u @unsub-ref] (u))
                           (doseq [pid (keys @pcs)] (close-peer! pid))
                           (reset! peer-queues {})
                           (close! ctrl)
                           ((:detach-media-session! room))))
            _ (reset! close-all-ref close-all!)
            sync-local! (fn []
                          (when-not @closed?
                            (let [all (active-slots)]
                              (-> (js/Promise.all
                                   (clj->js (mapv (fn [s]
                                                    (set-sender-epoch! ctrl s ((:outbound-media-key room))))
                                                  all)))
                                  (.catch (fn [_]
                                            (doseq [s all] (clear-sender! ctrl s))
                                            (close-all!)))))))
            sync-peer! (fn [pid purge?]
                         (when-not @closed?
                           (when-let [k ((:inbound-media-key room) pid)]
                             (set-receiver-epoch! ctrl pid k purge?))))
            ensure-pc! (fn [pid]
                         (let [pol ((:peer-media-rtc-policy room) pid)]
                           (if-not (:allowed pol)
                             (do (close-peer! pid) (emit! {:type :policy-refused :peer-id pid}) nil)
                             (let [ex (get @pcs pid)]
                               (if (and ex (= (:relay-only? ex) (:relay-only? pol)))
                                 ex
                                 (do
                                   (when ex (close-peer! pid))
                                   (let [^js pc (pc-factory {:peer-id pid
                                                             :relay-only? (:relay-only? pol)
                                                             :ice-transport-policy (if (:relay-only? pol) "relay" "all")
                                                             :encoded-insertable-streams? (not (exists? js/RTCRtpScriptTransform))})
                                         rec {:pc pc :relay-only? (:relay-only? pol) :making-offer? (atom false)
                                              :remote-tracks (atom []) :remote-by-mid (atom {}) :senders-by-slot (atom {}) :rx-count (atom 0)}]
                                     (set! (.-onicecandidate pc)
                                           (fn [^js ev]
                                             (when-not @closed?
                                               (let [allow-d (not (:relay-only? pol))
                                                     c (when-let [co (.-candidate ev)] (w/scrub-ice (.-candidate co) allow-d))]
                                                 (when (or (nil? (.-candidate ev)) (some? c))
                                                   (try
                                                     ((:send-media-signal! room) pid
                                                      {"kind" "ice"
                                                       "candidate" c
                                                       "sdpMid" (when-let [co (.-candidate ev)] (.-sdpMid co))
                                                       "sdpMLineIndex" (when-let [co (.-candidate ev)] (.-sdpMLineIndex co))})
                                                     (catch :default _ nil)))))))
                                     (set! (.-ontrack pc)
                                           (fn [^js ev]
                                             (when-not @closed?
                                               (let [tr (.-transceiver ev)
                                                     mid (when tr (.-mid ^js tr))
                                                     spec (or (when (string? mid) (get @(:remote-by-mid rec) mid))
                                                              (let [idx (dec (swap! (:rx-count rec) inc))]
                                                                (nth @(:remote-tracks rec) idx nil))
                                                              {:slot (first slots) :prefix 0})]
                                                 (try
                                                   (attach-receiver-transform! ctrl (.-receiver ev) pid
                                                                               {:stream-slot (:slot spec)
                                                                                :unencrypted-prefix-bytes (:prefix spec)})
                                                   (emit! {:type :track :peer-id pid :track (.-track ev) :stream-slot (:slot spec)})
                                                   (catch :default _ (close-peer! pid)))))))
                                     (try
                                       (doseq [[s {:keys [track prefix]}] @local-tracks]
                                         (let [sender (.addTrack pc track)]
                                           (swap! (:senders-by-slot rec) assoc s sender)
                                           (try
                                             (attach-sender-transform! ctrl sender {:stream-slot s :unencrypted-prefix-bytes prefix})
                                             (catch :default e
                                               (swap! (:senders-by-slot rec) dissoc s)
                                               (when (fn? (.-removeTrack pc))
                                                 (try (.removeTrack pc sender) (catch :default _ nil)))
                                               (throw e)))))
                                       (catch :default e
                                         (try (.close pc) (catch :default _ nil))
                                         (throw e)))
                                     (swap! pcs assoc pid rec)
                                     rec)))))))
            send-offer! (fn [pid {:keys [^js pc making-offer? relay-only?] :as entry}]
                          (if @closed?
                            (js/Promise.resolve nil)
                            (do
                              (reset! making-offer? true)
                              (-> (.createOffer pc)
                                  (.then (fn [^js offer]
                                           (let [st (.-signalingState pc)]
                                             (if (or @closed? (and (some? st) (not= "stable" st)))
                                               nil
                                               (.then (.setLocalDescription pc offer)
                                                      (fn [_]
                                                        (when (and (not @closed?) (.-sdp offer))
                                                          (when-let [clean (w/sanitize-sdp (.-sdp offer) (not relay-only?))]
                                                            ((:send-media-signal! room) pid
                                                             {"kind" "offer" "sdp" clean "tracks" (local-track-specs entry)})))))))))
                                  (.finally (fn [] (reset! making-offer? false)))))))
            connect-peer! (fn [pid]
                            (let [ok (atom false)]
                              (-> (enqueue-peer! pid
                                                 (fn []
                                                   (when-not @closed?
                                                     (when-let [entry (ensure-pc! pid)]
                                                       (.then (send-offer! pid entry)
                                                              (fn [_] (reset! ok true)))))))
                                  (.then (fn [_] @ok)))))
            unsub ((:subscribe! room)
                   (fn [ev]
                     (when-not @closed?
                       (case (:type ev)
                         :media-epoch-changed
                         (if (= (:peer-id ev) self-pid)
                           (do
                             (when (:purge-prior? ev) (purge-all-priors! ctrl))
                             (sync-local!))
                           (sync-peer! (:peer-id ev) (:purge-prior? ev)))
                         :direct-policy-changed
                         (enqueue-peer! (:peer-id ev)
                                        (fn []
                                          (when-let [ex (get @pcs (:peer-id ev))]
                                            (when (and (not (:allow-direct ev)) (not (:relay-only? ex)))
                                              (close-peer! (:peer-id ev))
                                              (when (:allowed ((:peer-media-rtc-policy room) (:peer-id ev)))
                                                (when-let [nx (ensure-pc! (:peer-id ev))]
                                                  (send-offer! (:peer-id ev) nx)))))))
                         :identity-revoked
                         (when-not ((:self-delegation-usable? room))
                           (close-all!))
                         :peer-left
                         (do (close-peer! (:peer-id ev)) (remove-peer! ctrl (:peer-id ev) true))
                         :self-delegation-invalid (close-all!)
                         :ws-closed (close-all!)
                         :media-signal
                         (let [pid (:from ev)
                               m (:payload ev)]
                           (when (map? m)
                             (enqueue-peer! pid
                                            (fn []
                                              (when-not @closed?
                                                (case (get m "kind")
                                                  "offer"
                                                  (when-let [entry (ensure-pc! pid)]
                                                    (when-let [sdp (get m "sdp")]
                                                      (when-let [clean (w/sanitize-sdp sdp (not (:relay-only? entry)))]
                                                        (let [^js pc (:pc entry)
                                                              polite? (pos? (compare self-pid pid))
                                                              sig-state (.-signalingState pc)
                                                              collision? (or @(:making-offer? entry)
                                                                             (and (some? sig-state) (not= "stable" sig-state)))]
                                                          (when (or (not collision?) polite?)
                                                            (let [prep (if (and collision? polite? (some? sig-state) (not= "stable" sig-state))
                                                                         (-> (.setLocalDescription pc #js {:type "rollback"})
                                                                             (.catch (fn [_] nil)))
                                                                         (js/Promise.resolve nil))]
                                                              (-> prep
                                                                  (.then (fn [_]
                                                                           (when-not @closed?
                                                                             (let [parsed (parse-track-specs (get m "tracks"))
                                                                                   updates (into {} (keep (fn [sp] (when (:mid sp) [(:mid sp) sp])) parsed))]
                                                                               (reset! (:remote-tracks entry) parsed)
                                                                               (when (seq updates)
                                                                                 (swap! (:remote-by-mid entry) #(into {} (take-last 32 (seq (merge % updates))))))
                                                                               (reset! (:rx-count entry) 0)
                                                                               (.setRemoteDescription pc #js {:type "offer" :sdp clean})))))
                                                                  (.then (fn [_] (when-not @closed? (.createAnswer pc))))
                                                                  (.then (fn [^js ans]
                                                                           (when (and ans (not @closed?))
                                                                             (.then (.setLocalDescription pc ans)
                                                                                    (fn [_]
                                                                                      (when (and (not @closed?) (.-sdp ans))
                                                                                        (when-let [ca (w/sanitize-sdp (.-sdp ans) (not (:relay-only? entry)))]
                                                                                          ((:send-media-signal! room) pid
                                                                                           {"kind" "answer" "sdp" ca "tracks" (local-track-specs entry)})))))))))))))))
                                                  "answer"
                                                  (when-let [entry (get @pcs pid)]
                                                    (when-let [sdp (get m "sdp")]
                                                      (when-let [clean (w/sanitize-sdp sdp (not (:relay-only? entry)))]
                                                        (let [parsed (parse-track-specs (get m "tracks"))
                                                              updates (into {} (keep (fn [sp] (when (:mid sp) [(:mid sp) sp])) parsed))]
                                                          (reset! (:remote-tracks entry) parsed)
                                                          (when (seq updates)
                                                            (swap! (:remote-by-mid entry) #(into {} (take-last 32 (seq (merge % updates))))))
                                                          (reset! (:rx-count entry) 0)
                                                          (.setRemoteDescription (:pc entry) #js {:type "answer" :sdp clean})))))
                                                  "ice"
                                                  (when-let [entry (get @pcs pid)]
                                                    (let [c (get m "candidate")]
                                                      (if (nil? c)
                                                        (.addIceCandidate (:pc entry) js/undefined)
                                                        (when-let [clean (w/scrub-ice c (not (:relay-only? entry)))]
                                                          (.addIceCandidate (:pc entry) #js {:candidate clean
                                                                                             :sdpMid (get m "sdpMid")
                                                                                             :sdpMLineIndex (get m "sdpMLineIndex")})))))
                                                  nil))))))
                         nil))))]
        (reset! unsub-ref unsub)
        ((:enable-media! room) true)
        (sync-local!)
        (doseq [pid ((:verified-peers room))] (sync-peer! pid false))
        {:room room
         :transforms ctrl
         :connect-peer! connect-peer!
         :add-local-track! (fn [track slot prefix]
                             (let [plen (or prefix 0)]
                               (swap! local-tracks assoc slot {:track track :prefix plen})
                               (when-not (contains? @(:tx-keys ctrl) slot)
                                 (set-sender-epoch! ctrl slot ((:outbound-media-key room))))
                               (doseq [[pid entry] @pcs]
                                 (let [sender (.addTrack (:pc entry) track)]
                                   (swap! (:senders-by-slot entry) assoc slot sender)
                                   (try
                                     (attach-sender-transform! ctrl sender {:stream-slot slot :unencrypted-prefix-bytes plen})
                                     (catch :default e
                                       (swap! (:senders-by-slot entry) dissoc slot)
                                       (when (fn? (.-removeTrack (:pc entry)))
                                         (try (.removeTrack (:pc entry) sender) (catch :default _ nil)))
                                       (close-peer! pid)
                                       (throw e)))
                                   (enqueue-peer! pid #(send-offer! pid entry))))))
         :subscribe! (fn [f] (swap! listeners conj f) (fn [] (swap! listeners disj f)))
         :peer-safety-number (fn [pid] ((:peer-safety-number room) pid))
         :media-safety-number (fn [] ((:media-safety-number room)))
         :close! close-all!})
      (catch :default e
        (if-let [c @close-all-ref]
          (c)
          ((:detach-media-session! room)))
        (throw e)))))
