> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-cljs

Pure, idiomatic ClojureScript SDK for the white-label AP2P E2E v1 protocol, built
on `core.async` and the shared `ap2p-wasm` Rust/WASM core (zero external JS crypto
packages).

## Public API Purity

All public namespaces (`ap2p.config`, `ap2p.identity`, `ap2p.invite`, `ap2p.session`,
`ap2p.mailbox`, `ap2p.pins`, `ap2p.room`, `ap2p.crdt`, `ap2p.media`) accept and return only
persistent Clojure maps, vectors, keywords, strings, byte sequences, opaque redacted
handles, and `core.async` channels. JS/WASM interop is strictly isolated inside
`ap2p.impl.*` and enforced by `test/purity_gate.sh`.

## Capabilities

- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`, 60-digit safety numbers, rooms, 1:1 sessions, and offline mailboxes with adaptive slow-link replay.
- **Multi-home striping & failover:** configure `:endpoints` across `ap2p.room`, `ap2p.mailbox`, and `ap2p.pins`, and encode/parse multi-endpoint invites in `ap2p.invite`.
- **Encrypted blobs & CAR/CID pinning (`ap2p.pins`):** `connect`, `put-blob!`, `put-blob-chunked!`, `get-blob!`, `get-blob-chunked!`, `commit-manifest!`, `pin-blob-store`, and DataChannel `make-sender` / `make-receiver`. Uses single-shot CARv1 (`<= 64 MiB`) on fast links and falls back to resumable block-by-block uploads (`<= 256 MiB`).
- **CRDT sync (`ap2p.crdt`):** `AP2C` v1 adapters (`connect-yjs!`, `connect-automerge!`) for live room sync, ephemeral awareness, and async mailbox catch-up with optional `:blob-store` snapshot offload and segmented mailbox fallback.
- **Opt-in cover traffic:** `:cover-traffic` options on `ap2p.room` emit padded AEAD-encrypted chaff frames.
- **Multi-device delegation & revocation (`ap2p.identity`, `ap2p.room`):** `create-device-link-request`, `issue-delegation-cert`, `pairing-safety-number`, `with-delegation`, `issue-revocation-tombstone`, and `make-revocation-store`.
- **Post-quantum E2E media (`ap2p.media`):** RFC 9605 `SFrame` (`make-sender`, `make-receiver`, `sender-seal`, `receiver-open`) plus browser WebRTC Encoded Transform helpers (`create-transform-controller`, `start-media-session!`).
- **Full SDK parity:** pairwise unicast (`send-msg-to!`, `send-binary-to!`, `send-blob!`), raw key-seed import (`ap2p.identity/from-key-seeds`), verified peer keys and transport status (`peer-public-keys`, `peer-identity`, `peer-transport`), auto-reconnect with `wake!` and `:relay-error`, persistent mailbox cursors / `poll-messages!` / paged `replay!` / shared `open-mint-token-provider`, `64 MiB` default stream ceiling, and `ap2p.turn/credentials-provider`.

## Verification

```sh
./run-tests.sh
```
