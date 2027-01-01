(ns ap2p.turn
  "Short-lived TURN credential fetching and caching over hardened HTTP transport."
  (:require [ap2p.impl.transport :as tr]))

(defn server-urls [server] (tr/turn-server-urls server))
(defn server-username [server] (tr/turn-server-username server))
(defn server-credential [server] (tr/turn-server-credential server))

(defn credentials-provider [opts] (tr/make-turn-provider opts))
(defn current-servers [provider] @(:cached provider))
(defn fetch-servers! [provider] (tr/turn-fetch-servers! provider))
