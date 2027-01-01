(ns ap2p.invite
  "URL fragment invite helpers with automatic fragment scrubbing."
  (:require [ap2p.impl.transport :as transport]
            [ap2p.impl.wasm :as impl]))

(defn encode-fragment
  "Encodes SECRET as a bare (`#<secret>`) or named (`#<param>=<secret>`) URL fragment."
  ([secret] (impl/encode-invite-fragment secret nil))
  ([secret param] (impl/encode-invite-fragment secret param)))

(defn encode-multi-fragment
  "Encodes SECRET and a collection of ENDPOINTS into a URL fragment.
   Returns the legacy single-secret form when ENDPOINTS is empty."
  ([secret endpoints] (impl/encode-multi-invite-fragment secret endpoints nil))
  ([secret endpoints param] (impl/encode-multi-invite-fragment secret endpoints param)))

(defn parse-fragment
  "Parses a room secret handle from a URL fragment, or returns nil."
  ([fragment] (impl/parse-invite-fragment fragment nil))
  ([fragment param] (impl/parse-invite-fragment fragment param)))

(defn parse-multi-fragment
  "Parses a room secret handle and endpoint vector (`{:secret s :endpoints [...]}`)
   from a URL fragment, or returns nil."
  ([fragment] (impl/parse-multi-invite-fragment fragment nil))
  ([fragment param] (impl/parse-multi-invite-fragment fragment param)))

(defn scrub-url
  "Returns URL with any `#...` fragment stripped."
  [url]
  (impl/scrub-url url))

(defn consume-from-location!
  "Reads a room secret from the URL fragment and immediately removes the
   fragment via history replacement so trackers never observe it."
  ([] (transport/consume-invite-from-location! {}))
  ([opts] (transport/consume-invite-from-location! opts)))

(defn consume-multi-from-location!
  "Reads `{:secret s :endpoints [...]}` from the URL fragment and immediately
   removes the fragment via history replacement so trackers never observe it."
  ([] (transport/consume-multi-invite-from-location! {}))
  ([opts] (transport/consume-multi-invite-from-location! opts)))
