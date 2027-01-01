(ns ap2p.config
  "White-label namespace configuration for AP2P E2E v1."
  (:require [ap2p.impl.wasm :as impl]))

(defn namespace-config
  "Creates a validated namespace configuration handle.
   No vendor default is ever supplied."
  ([ns-str] (impl/namespace-config ns-str))
  ([ns-str opts] (impl/namespace-config ns-str opts)))

(defn info
  "Returns {:namespace :channel-label :storage-prefix} for CFG."
  [cfg]
  (impl/config-info cfg))

(defn close!
  "Frees the underlying WASM handle idempotently."
  [cfg]
  (impl/close! cfg))
