# 🌀 FREEHOLE

A high-performance, decentralized sovereign file transfer tool for **Freenet** and **WebRTC/IPFS**. FREEHOLE provides zero-knowledge, end-to-end encrypted, asynchronous file sharing on Freenet and real-time P2P through both a fast CLI interface (`fh`) and a modern web dashboard.

---

## 🚀 Overview & Architecture

FREEHOLE uses a hybrid architecture designed for speed, privacy, and reliability:

1. **⚡ Direct P2P Stream (WebRTC DataChannel)** *(Default Mode)*:
   - Inspired by **FilePizza**, files are streamed directly between peers using binary `RTCDataChannel` (64KB chunks).
   - **Zero Base64 & Zero Graph Flooding**: File chunks travel over UDP/SCTP wire speed, completely bypassing database storage.
   - Built-in flow control and backpressure management (`bufferedAmount`) to maintain low memory overhead even with large files.

2. **📡 Rendezvous on the Relay ([scobru/delay](https://github.com/scobru/delay))**:
   - P2P and IPFS transfers use a small mailbox on the relay (~2-10 KB per transfer) for the SDP offer/answer or the IPFS CID. Freenet mode does not use it.
   - The relay stores messages under a hash of the sync code and encrypted with it, and drops them after 24 hours.
   - Sender and receiver must use the same relay (`--url`).

3. **☁️ IPFS Relay ([scobru/delay](https://github.com/scobru/delay))** *(`--ipfs` Mode)*:
   - When direct P2P is unavailable (e.g. restrictive enterprise firewalls) or when asynchronous delivery is needed, files can be staged decentralized on IPFS.
   - Powered by **[delay](https://github.com/scobru/delay)**, the companion IPFS relay and pinning service (`https://delay.scobrudot.dev`).
   - Automatically unpins and clears cached files upon successful receiver confirmation.

4. **🔒 End-to-End Encryption (E2EE)**:
   - All files are encrypted client-side using **AES-256-GCM** with **PBKDF2-HMAC-SHA-256** (100,000 iterations) key derivation.
   - The sync code (e.g., `k7mq-2xwd-9fhr-t4pn`, 80 random bits) serves as both the rendezvous key and the decryption key. Relays and network peers never see plaintext or filenames.

5. **🏎️ Local Discovery (LAN)**:
   - Automatic local peer discovery on local networks using UDP Multicast.

---

## 🛠️ Features

- 🔐 **End-to-End Secure**: Zero-knowledge encryption on the sender, decrypted only by the receiver.
- ⚡ **Wire-Speed P2P**: Direct WebRTC DataChannel streaming without intermediaries.
- ☁️ **Decentralized Relay**: Seamless fallback to IPFS via [scobru/delay](https://github.com/scobru/delay).
- 📦 **Shared Universal Core**: Identical crypto, WebRTC, and signaling logic across CLI and Browser.
- 🔗 **Short Sync Codes**: 16 characters without look-alike letters (e.g., `k7mq-2xwd-9fhr-t4pn`).
- 🔄 **Auto Cleanup**: The relay unpins staged files when the receiver confirms, or after 24 hours.

---

## 💻 CLI Interface (`fh`)

The CLI binary is named **`fh`** (or **`freehole`**).

### Installation

```bash
# Global installation from GitHub
npm install -g git+https://github.com/scobru/freehole.git

# Or run instantly via npx (Zero install)
npx github:scobru/freehole send <file-path>

# Or from local clone:
# git clone https://github.com/scobru/freehole.git && cd freehole && npm install && npm link
```

### Commands

| Command | Description |
|---------|-------------|
| `fh send <file> [options]` | Encrypts and sends a file via WebRTC P2P (or IPFS relay), outputting a sync code. |
| `fh receive <code> [options]` | Downloads and decrypts a file using the sync code. |
| `fh list` | Lists currently active transfers (experimental). |

### CLI Options

| Option | Shorthand | Description | Default |
|--------|-----------|-------------|---------|
| `--freenet`, `--fn` | | Send or receive via decentralized Freenet chunk contracts (serverless, async). | `false` |
| `--p2p` | | Use direct WebRTC DataChannel streaming. | `true` (Default) |
| `--ipfs`, `--relay` | | Send via IPFS relay instead of direct P2P. | `false` |
| `--url <url>` | `-u` | Relay URL for P2P and IPFS, the same for sender and receiver. | `https://delay.scobrudot.dev` |
| `--token <token>` | `-t` | Bearer token, only for an IPFS relay that requires one. | _(none)_ |

### Examples

```bash
# 1. Sovereign transfer over Freenet (Chunk contracts, async, serverless)
fh send archive.zip --freenet
fh receive p3vn-8ktz-1wqe-6hyr --freenet

# 2. Direct WebRTC P2P transfer (Recommended, high speed)
fh send my-video.mp4
fh receive k7mq-2xwd-9fhr-t4pn

# 3. Staged transfer via IPFS relay (scobru/delay)
fh send backup.zip --ipfs
fh receive x5gb-0rcj-7msd-2fva

# 4. Using a custom IPFS relay
fh send document.pdf --ipfs -u https://my-relay.example.com -t my_secret_token
fh receive x5gb-0rcj-7msd-2fva -u https://my-relay.example.com
```

---

## 🌌 Freenet Integration: Sovereign dApp & Chunk Storage

FreeHole features native integration with [Freenet](https://freenet.org), following the architectural patterns from [Orto](https://github.com/scobru/orto):

1. **Chunk Contracts (`contracts/chunk.wasm`) & Erasure Coding (`freenet-blob`)**:
   - Files are sliced into 256 KB shards with **Reed-Solomon Forward Error Correction (FEC)** via [scobru/freenet-blob](https://github.com/scobru/freenet-blob), allowing full recovery and self-healing repair even if some shards are unreachable.
   - Each shard is encrypted client-side using **AES-256-GCM** with deterministic per-shard IVs (`baseIv` + chunk index).
   - Chunks are content-addressed and stored as immutable contracts hashed with **BLAKE3** (`params = blake3(chunk)`).
   - No central server, no IPFS pinning service (`delay`), 100% serverless and peer-to-peer.

2. **Rendezvous Channel (`contracts/wormhole_channel.wasm`)**:
   - A lightweight channel contract keyed by `blake3("wormhole-channel-v1:" + code)`.
   - Stores the encrypted file manifest (file metadata, chunk addresses list).
   - Converges deterministically following join-semilattice merge laws.

3. **Web dApp in Freenet Web Container**:
   - The web interface (`web/`) is vendorized and compiled to run inside Freenet's sandboxed web container.
   - Run `npm run freenet:publish` to build and deploy or update the web dApp via `fdev`.
   - **Published Web Contract Address**: `6d7GS576m4QBnsHh6fjdYYJfBZbCkR1W7Cu2xaqa78sp`
   - **Local Gateway URL**: [http://127.0.0.1:7509/v1/contract/web/6d7GS576m4QBnsHh6fjdYYJfBZbCkR1W7Cu2xaqa78sp/](http://127.0.0.1:7509/v1/contract/web/6d7GS576m4QBnsHh6fjdYYJfBZbCkR1W7Cu2xaqa78sp/)

---

## 🌐 Web Application

### Local Development

1. Navigate to the `web` directory:
   ```bash
   cd web
   yarn install
   ```

2. Start the Vite development server:
   ```bash
   yarn dev
   ```

The web interface will be available at `http://localhost:5173`.

---

## 🏗️ Project Structure

```text
wormhole/
├── contracts/
│   ├── channel/              # Rust/WASM rendezvous channel contract (BLAKE3)
│   ├── chunk.wasm            # Immutable content-addressed chunk contract
│   └── wormhole_channel.wasm # Compiled channel contract
├── src/
│   ├── index.js              # CLI Application (binary: 'fh')
│   └── core.js               # CLI proxy for shared transfer logic
├── web/
│   ├── src/
│   │   ├── shared/
│   │   │   ├── freenet.js       # Freenet chunking, BLAKE3 addressing, AES-256-GCM & Reed-Solomon FEC
│   │   │   └── wormhole-core.js # UNIVERSAL CORE (Crypto, WebRTC DataChannel, Relay Rendezvous, IPFS)
│   │   ├── main.js           # Frontend Logic & UI Controller
│   │   └── core-proxy.js     # Browser alias resolution
│   ├── styles/
│   │   └── wormhole.css      # Design System & Styling
│   └── index.html            # Web Entry Point
├── package.json              # Main project config (defines 'fh' binary)
└── README.md                 # Project Documentation
```

---

## ⚙️ Configuration & Companion Services

FREEHOLE works out of the box with zero configuration, using preconfigured defaults:

| Variable | Description | Default |
|----------|-------------|---------|
| `VITE_RELAY_URL` | URL of the relay backend ([scobru/delay](https://github.com/scobru/delay)). | `https://delay.scobrudot.dev` |
| `VITE_AUTH_TOKEN` | CLI only: bearer token for a relay that requires one. | _(none)_ |

The web app never sends a token, because anything built into a public site is public. Its relay must accept uploads without one: on [scobru/delay](https://github.com/scobru/delay), set `PUBLIC_UPLOADS=true`.

### Companion Project: [scobru/delay](https://github.com/scobru/delay)
The IPFS relay backend is powered by **[scobru/delay](https://github.com/scobru/delay)**, a lightweight IPFS upload and pinning microservice that supports:
- Chunked file ingestion (`POST /api/v1/ipfs/upload`)
- Direct streaming download (`GET /api/v1/ipfs/cat/:cid`)
- Rendezvous between sender and receiver, with unpinning on receipt or expiry (`/api/v1/wormhole/:id`)

---

## 🛡️ Security & Privacy

1. **Zero-Knowledge Architecture**: The relay ([scobru/delay](https://github.com/scobru/delay)) only sees encrypted bytes and a hash of the sync code.
2. **Ephemeral Signaling**: Rendezvous messages on the relay expire after 24 hours.
3. **Automatic Cache Purge**: When using `--ipfs`, the [delay](https://github.com/scobru/delay) relay unpins the file when the download completes.

---

Built with ❤️ by [scobru](https://github.com/scobru).  
*Securing the decentralized web, one chunk at a time.*
