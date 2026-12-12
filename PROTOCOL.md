# LAN Sync & Monitor Wire Protocol Specification (`LANP` v1)

## 1. General Rules

- **Byte Order:** Big-Endian (Network Byte Order).
- **Magic Header:** `0x4C414E50` (ASCII `"LANP"`, bytes `4C 41 4E 50`).
- **Protocol Version:** `0x01` (present in **both** UDP and TCP headers).
- **String Encoding:** Length-prefixed UTF-8:
  - `[4B signed int byteLength][byteLength bytes UTF-8]`
  - `DataOutputStream.writeUTF()` / `readUTF()` are **prohibited** because of the 65,535-byte limit.
  - `ObjectInputStream` / `ObjectOutputStream` are **prohibited**.
- **Frame Size Limit (`MAX_FRAME_SIZE`):** `1,048,576` bytes (`1 MiB`). Any frame declaring `length < 0` or `length > MAX_FRAME_SIZE` MUST be rejected immediately before memory allocation.

---

## 2. Cryptographic Node Identity & Anti-Spoofing

- Each node generates an ephemeral **Ed25519** keypair at startup (`NodeIdentity`).
- `nodeUuid` is **self-certifying**: derived deterministically from the first 16 bytes of `SHA-256(publicKey.getEncoded())` formatted as a UUID string.
  - Eliminates accidental or misconfigured `nodeUuid` collisions across processes on the same host or LAN.
  - Prevents any peer from claiming another node's `nodeUuid` without possessing its Ed25519 private key.
- `BEACON`, `BYE`, `CLIPBOARD_SYNC`, and `FILE_REQ` include `senderPublicKey` (X.509 Ed25519 bytes, 44B), an 8-byte `nonce`, and a 64-byte `Ed25519` signature over the canonical message fields.
- Receivers validate:
  1. `deriveNodeUuid(senderPublicKey).equals(senderUuid)`
  2. `Ed25519.verify(senderPublicKey, canonicalBytes, signature)`
  3. `(senderUuid, nonce)` is not a replayed nonce (per-peer isolated anti-replay window in `IdentityVerifier` to resist cross-peer cache eviction).
  4. Cross-check against `NeighborTable` (logs `SECURITY_WARNING` if an existing UUID changes source IP unexpectedly or a new UUID reuses an existing peer's display name).
- **Honest Scope Boundary:** Payloads are **signed, not encrypted**, so Wireshark inspection remains transparent as required by the course project. A malicious peer can still generate a brand-new keypair and pick a deceptive `hostname`/`senderName`, so the UI always surfaces both `senderName`, short `nodeUuid` fingerprint, and verified socket IP. See [SECURITY.md](SECURITY.md) for the full threat model and known limitations.

---

## 3. UDP Wire Format

Every UDP datagram begins with a **6-byte header**:

```text
+-------------------+------------+------------+-----------------------+
| Magic (4 bytes)   | Version(1) | Type (1)   | Payload (variable)    |
| 0x4C 41 4E 50     | 0x01       | opcode     | ...                   |
+-------------------+------------+------------+-----------------------+
```

- **Discovery Multicast Address:** `239.10.20.30`
- **Discovery UDP Port:** `8888`
- **Neighbor TTL:** `6,000 ms` (`6s`) measured with monotonic `System.nanoTime()`.

### 3.1 UDP Message Types

| Opcode | Name | Transport | Payload Fields (in order) |
| :--- | :--- | :--- | :--- |
| `0x01` | `BEACON` | Multicast / Broadcast | `String nodeUuid`, `String hostname`, `String osName`, `byte presenceCode` (`0=AVAILABLE`, `1=BUSY`, `2=DO_NOT_DISTURB`), `int tcpListenPort`, `int udpUnicastPort`, `long timestampEpochMs`, `long nonce`, `byte[] publicKey`, `byte[] signature` |
| `0x02` | `BYE` | Multicast / Broadcast | `String nodeUuid`, `long nonce`, `byte[] publicKey`, `byte[] signature` |
| `0x10` | `PING` | UDP Unicast | `String senderUuid`, `long pingId`, `long t1Nano` |
| `0x11` | `PONG` | UDP Unicast | `String responderUuid`, `long pingId`, `long t1Nano` (echoed verbatim) |

---

## 4. TCP Framing Wire Format

Every TCP message uses a **10-byte frame header** aligned with UDP, followed by `length` payload bytes:

```text
+-------------------+------------+------------+-------------------+-----------------------+
| Magic (4 bytes)   | Version(1) | Type (1)   | Length (4 bytes)  | Payload (Length B)    |
| 0x4C 41 4E 50     | 0x01       | opcode     | 0..MAX_FRAME_SIZE | ...                   |
+-------------------+------------+------------+-------------------+-----------------------+
```

Receivers MUST read header fields and payload using `DataInputStream.readFully(...)` and validate Magic Header, Protocol Version (`0x01`), and `0 <= Length <= MAX_FRAME_SIZE`.

### 4.1 TCP Frame Types

| Opcode | Name | Payload Fields (in order) |
| :--- | :--- | :--- |
| `0x01` | `CLIPBOARD_SYNC` | `String senderUuid`, `String senderName`, `int senderTcpPort`, `int senderUdpPort`, `long nonce`, `byte[] senderPublicKey`, `String textContent`, `byte[] signature` |
| `0x02` | `FILE_REQ` | `String transferId`, `String senderUuid`, `String senderName`, `int senderTcpPort`, `int senderUdpPort`, `long nonce`, `byte[] senderPublicKey`, `String fileName`, `long fileSizeBytes`, `byte[] signature` |
| `0x03` | `FILE_RESPONSE` | `String transferId`, `byte accepted` (`1=ACCEPT`, `0=REJECT`), `String reason` |
| `0x04` | `FILE_CHUNK` | `String transferId`, `int sequenceNumber`, `int dataLength` (`1..65536`), `byte[dataLength] chunkBytes` |
| `0x05` | `FILE_END` | `String transferId`, `String sha256Hex`, `long totalBytesSent` |
| `0x06` | `FILE_CANCEL` | `String transferId`, `String reason` |

---

## 5. Connection & Session Flows

### 5.1 Clipboard Sync (`0x01`)
1. Clipboard Sync supports **UTF-8 text only** (`DataFlavor.stringFlavor`). Non-text clipboard content (images, files) must be rejected on the sender UI with a clear notice.
2. Before opening TCP, sender validates that the complete encoded frame payload fits within `MAX_FRAME_SIZE` (`1 MiB`). Oversized payloads must be rejected locally with a user-facing warning rather than truncated.
3. Sender connects to receiver's `tcpListenPort`, writes one signed `CLIPBOARD_SYNC` frame (including `senderTcpPort` and `senderUdpPort` for reverse reachability), and closes the connection cleanly.
4. Receiver verifies the Ed25519 signature, self-certifying UUID, and nonce; applies per-sender sliding-window rate limiting (`15 / 30s`); then ignores OS clipboard overwrite if:
   - `senderUuid` equals local `nodeUuid`,
   - sender triggers `IP_MISMATCH` or `NAME_IMPERSONATION` security warning (preview only),
   - `Known LAN peers only` protection is enabled and sender is an unrecognized `NEW_PEER` (preview only),
   - local presence status is `DO_NOT_DISTURB` (logged as `CLIPBOARD_IGNORED`),
   - auto-overwrite toggle is disabled, or
   - incoming text equals current local clipboard content (anti-echo loop).

### 5.2 Dedicated File Transfer Session (`0x02` .. `0x06`)
Each file transfer uses a **dedicated TCP connection** so large transfers never block Clipboard Sync.

1. Sender opens TCP connection to receiver's `tcpListenPort` and sends signed `FILE_REQ` (initial server handshake timeout: `20s`), carrying `senderTcpPort` and `senderUdpPort` so the receiver can also reach back if needed.
2. Receiver switches the connection `SO_TIMEOUT` to `90s`, verifies the Ed25519 signature + self-certifying UUID + nonce, enforces per-sender rate limits (`10 FILE_REQ / 30s`), checks local `PresenceStatus`, and applies the receiver-side `FileReceivePolicy` (`WARN_AND_QUARANTINE`, `BLOCK_EXECUTABLES`, or `SAFE_ALLOWLIST_ONLY`):
   - If `DO_NOT_DISTURB`, rate-limited, policy-blocked, out of disk space, or exceeding `maxReceiveFileSizeBytes` (`2 GiB` default), receiver immediately replies `FILE_RESPONSE(REJECT, reason)` without interrupting the user with a popup, logs `FILE_REJECTED` (and `SECURITY_WARNING` when applicable), and closes the connection.
   - Otherwise, receiver sanitizes `fileName` (stripping Path Traversal, control chars, Unicode BiDi/RLO spoofing chars, and trailing dots), evaluates filename risk (executables, double extensions, whitespace padding), prompts the user (`Accept` / `Reject` — with 3s cooldown, mandatory confirmation checkbox, and `Reject` as default for high-risk/suspicious files), and replies with `FILE_RESPONSE` on the **same** TCP connection.
3. If `accepted == 0`, both sides close the connection.
4. If `accepted == 1`:
   - Sender streams sequential `FILE_CHUNK` frames (up to `65,536` bytes per chunk) while updating a single-pass `SHA-256` `MessageDigest`.
   - Receiver inspects leading bytes (Magic Bytes: `MZ`, `ELF`, `Mach-O`, `#!`, `OLE2`) across initial chunks to detect extension spoofing (e.g. Windows PE disguised as `.pdf`/`.jpg`), immediately aborting and deleting `.part` on spoofed executables.
   - Receiver writes incoming chunks to a temporary `.part` file while updating its own single-pass `SHA-256` `MessageDigest`.
   - Sender finishes with `FILE_END(transferId, sha256Hex, totalBytesSent)`.
   - Receiver verifies byte count and `SHA-256` digest; on match, atomically moves/renames `.part` to the target file (routing high-risk executables to `Quarantine/`), applies OS-level landing hardening (POSIX `0644` non-executable permissions; Windows NTFS Mark-of-the-Web `:Zone.Identifier` `ZoneId=3`), and replies `FILE_RESPONSE(transferId, 1, ...)`; on mismatch or `FILE_CANCEL` or I/O failure, deletes `.part` and replies `FILE_RESPONSE(transferId, 0, reason)` when reachable.

---

## 6. Presence Status Semantics

| Status | Code | UI Indicator | Clipboard Sync (Inbound) | File Transfer (`FILE_REQ` Inbound) | UDP `PING`/`PONG` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AVAILABLE` | `0x00` | Green | Auto-overwrite allowed (if toggle ON) | Prompts user (`Accept`/`Reject`) | Responds normally |
| `BUSY` | `0x01` | Amber/Orange | Auto-overwrite allowed (if toggle ON); sender UI shows Busy hint | Prompts user (`Accept`/`Reject`); sender UI warns peer is Busy | Responds normally |
| `DO_NOT_DISTURB` | `0x02` | Red | Auto-overwrite blocked (`CLIPBOARD_IGNORED`) | Auto-rejected without popup (`FILE_RESPONSE = REJECT`) | Responds normally (passive health check) |
