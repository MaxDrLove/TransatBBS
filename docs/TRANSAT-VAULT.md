# TRANSAT-VAULT 1 — sealed keys and data at rest

TRANSAT-VAULT protects what a station keeps on its disk with a
**passphrase**:

1. the pre-shared key file is **sealed**;
2. a station started with a sealed key keeps its logs, received files,
   images and relay hand-offs **encrypted and authenticated**.

One rule for operators: *seal the key, and the station encrypts what it
stores.* A station started with a clear 32-byte key file behaves as in V1.2.

Everything below is normative unless marked *informative*. The C program is
the reference implementation. The JavaScript core in `index.html` implements
sections 1 and 2 bit-exactly.

## 1. Passphrase and key derivation

- The passphrase is 8 to 255 bytes, taken as raw bytes.
- It is typed at a prompt without echo, or read from the first line of
  `--pass-file FILE` (line ending removed). The file may live on a removable
  medium that is taken away when the station is left.
- `master = PBKDF2-HMAC-SHA256(passphrase, salt, iterations, 32 bytes)`.
- Sub-keys: `sub(label) = SHA-256(label || master)`.
- New files use 200000 iterations. A reader accepts 1000 to 10000000.

PBKDF2 test vectors (RFC 7914 section 11), 64 output bytes:

| Passphrase, salt, iterations | Output |
| --- | --- |
| `passwd`, `salt`, 1 | `55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783` |
| `Password`, `NaCl`, 80000 | `4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d` |

## 2. Sealed key file (100 bytes)

```text
"TBK1" | iterations (BE32) | salt(16) | nonce(12) | ct(32) | tag(32)
```

- `ct = ChaCha20(sub("TRANSAT-KEY/1/encryption"), counter 1, nonce) XOR psk`.
- `tag = HMAC-SHA256(sub("TRANSAT-KEY/1/authentication"), bytes 0..67)`.
- A wrong passphrase or a damaged file fails the tag; nothing is revealed.
- `--key-file F` recognises a sealed file by its size and magic.
- Tools:
  - `--gen-key F --seal` and `--key-import F --seal` write a sealed file
    directly, so the key never touches the disk in clear;
  - `--key-seal IN OUT` and `--key-unseal IN OUT` convert an existing file;
  - `--key-print F` accepts a sealed file.

Test vector: psk = `00 01 .. 1f`, passphrase `correct horse battery`,
1000 iterations, salt = `a0 .. af`, nonce = `c0 .. cb`:

```text
master  6e410031143d026d129dd0b0fa867bd2bc11d22b50db8aabcf93eb8c22c4667a
file    54424b31000003e8a0a1a2a3a4a5a6a7a8a9aaabacadaeafc0c1c2c3c4c5c6c7
        c8c9cacb28952a0285f4495fb13716f520dee5fa4a4d42625313f99fb5db8f48
        d013382277c328d2d0f0f000313d051b0b1389fab345914b891064a081153ea2
        7442ffc2
```

## 3. Vault of a data directory

A data directory becomes a vault the first time a station starts in it with
a sealed key. The same passphrase opens the key and the vault.

### 3.1 Identity file `data_ID/vault.id` (56 bytes)

```text
"TBS1" | iterations (BE32) | salt(16) | check(32)
check = HMAC-SHA256(sub("TRANSAT-VAULT/1/check"), bytes 0..23)
```

- It is created once, atomically. `master` comes from the passphrase and
  this salt.
- A wrong passphrase is detected at start through `check`.
- A station started with a clear key in a directory that holds `vault.id`
  refuses to start.

Test vector: passphrase `correct horse battery`, 1000 iterations,
salt = `50 .. 5f`:

```text
54425331000003e8505152535455565758595a5b5c5d5e5f65a99d83f109fe02
6320741cf6ffdedafdb11dcbebfe53d035c12159ded751ca
```

### 3.2 What is encrypted

| Data | Clear station | Vault |
| --- | --- | --- |
| Message logs (`inbox.log`, `sent.log`, `bulletins.log`, `alerts.log`, `registry.log`, `chat.log`, `files.log`) | text lines | `NAME.tbv`, record file (3.3) |
| Received files, partial files, VISION images | as received | `NAME.tbv`, sealed file (3.4) |
| Relay hand-off entries | clear form | sealed form |
| Spool frames | ciphertext under the link keys | unchanged |
| `seq`, `vault.id`, `telegrams.txt` (ciphertext groups) | clear | clear |

### 3.3 Record file (logs)

```text
"TBV1" | record | record | ...
record = len (BE16) | nonce(12) | ct(len) | tag(16)
```

- `ct = ChaCha20(sub("TRANSAT-VAULT/1/log-encryption"), counter 1, nonce) XOR line`.
  `line` is the text line of the clear log, without its newline, at most
  8192 bytes. The nonce is random.
- `tag` = the first 16 bytes of
  `HMAC-SHA256(sub("TRANSAT-VAULT/1/log-authentication"), "L" || name || 0x00 || len || nonce || ct)`,
  where `name` is the clear log name, for example `inbox.log`.
- A record is appended with a single write, then fsynced.
- A reader stops at the first truncated or invalid record and reports it.

Test vector, same passphrase and salt as 3.1, name `inbox.log`,
nonce = `10 .. 1b`, line
`2026-12-28 12:00:00 seq=0000002a sent=2026-12-28 12:00:00 HELLO`:

```text
003f101112131415161718191a1b0967c5d5e4698edd790f20dca8dc2588d836
43289093e77554f1ba4e95c414e0fc275ef9763127cef4f3e339829051e6b6f3
bca0b7e979afd21981ab9cffa919c1de1707d766a14e4cf5380d2a643b
```

### 3.4 Sealed file

```text
"TBF1" | nonce(12) | ciphertext | tag(32)
```

- The byte at plaintext position `p` is XORed with byte `p` of the
  ChaCha20 keystream of `sub("TRANSAT-VAULT/1/file-encryption")`, the
  file's random nonce, and a block counter starting at 1. Position `p`
  therefore lies in block `1 + p / 64`, which allows writes at any offset
  (file blocks arrive one by one).
- `tag = HMAC-SHA256(sub("TRANSAT-VAULT/1/file-authentication"), "F" || bytes 0..15 || ciphertext)`.
  It is appended when the file is complete. A partial file (`.part`) has no
  tag.
- A file transfer is checked against the sender's SHA-256 of the plaintext
  before the tag is written.

### 3.5 Reading

- Console: `read [BOX] [N]` shows the last N entries (default 10) of a log:
  `inbox`, `sent`, `bulletins`, `alerts`, `registry`, `chat` or `files`. It
  works on clear stations too.
- Console: `export NAME PATH` writes a received file in clear to `PATH`
  (a new file, mode 0600).
- Offline: `--node ID --key-file F --vault-read BOX [N]` and
  `--node ID --key-file F --vault-export NAME PATH`.

## 4. Relay hand-off keys

A process that forwards to the directory `DIR` (TRANSAT-NET section 4)
opens the vault of `DIR` with its own passphrase and seals its entries with
`sub("TRANSAT-VAULT/1/handoff-encryption")` and
`sub("TRANSAT-VAULT/1/handoff-authentication")` of that vault.

- The processes of one office therefore share one passphrase.
- If `DIR` has no `vault.id` yet, the writer creates it.
- A clear station refuses to forward into a vault, and a vault station
  refuses clear entries in its outbox (they are set aside as `.bad`).

## 5. Limits (*informative*)

- The vault protects a station that is **switched off**: a seized disk, a
  lost laptop. A running station holds its keys in memory.
- The passphrase is only as strong as its entropy. PBKDF2 slows guessing
  down; it does not make a short passphrase safe.
- File names, sizes, record lengths and the time of each write stay
  visible.
- The end of a record file can be cut off without detection (records are
  not chained).
- Deleting the clear key after `--key-seal` does not erase it from the
  medium. Prefer `--gen-key F --seal` on a new station.
