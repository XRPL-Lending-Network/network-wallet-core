# Threat model

What this library protects, against whom, and what it does not try to do.

## Assets

1. The account secret: family seed, BIP-39 mnemonic and passphrase, or raw
   private key.
2. The account password that encrypts it.
3. Signatures made with the key (transactions and messages).

## Trust boundaries

- Trusted: the process the library runs in, its JavaScript runtime and
  Web Crypto implementation, and the installed dependencies: the direct ones
  (`xrpl`, `ripple-keypairs`, `@noble/curves`, `@scure/bip32`,
  `@scure/bip39`, pinned to exact versions) and what they bring in through
  version ranges (`ripple-binary-codec`, which serialises what is signed,
  `ripple-address-codec`, `@xrplf/isomorphic`, `@noble/hashes`,
  `@scure/base`, `bignumber.js`, `ws` and others). Applications should
  commit a lockfile.
- Callers: values of the wrong type are treated as untrusted input too
  (the library is reachable from plain JavaScript and parsed JSON).
- Untrusted: everything that is persisted (vault file, IndexedDB rows,
  backup files), everything read back from it, and every transaction or
  message handed in for signing.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| A stored container or backup is stolen | PBKDF2-SHA-256 with 600,000 iterations (OWASP 2023), AES-256-GCM with a non-extractable key, a fresh 16-byte salt and 12-byte IV per encryption. The password is the remaining protection: `save` and `changePassword` refuse fewer than 8 characters unless the caller opts out, and always refuse an empty or non-string password. |
| A container is swapped between addresses | The classic address is AES-GCM additional data; a moved container fails to decrypt. A decrypted secret must also derive the record's address (`withWallet`, `reveal`, `changePassword`, `importBackup`). |
| Tampered or malformed stored data | Strict parsing before decryption: exact key set for containers, fixed algorithm names, iteration range 600,000..10,000,000, string lengths checked before decoding, canonical base64, exact salt and IV sizes, bounded ciphertext, backup (16 KiB) and vault file (4 MiB, on read and on write) sizes, classic-address format for record keys, exact top-level keys of the vault file. AES-GCM authenticates the rest. A symlink or a non-regular file at the vault path is refused. Stores refuse to write a record they would refuse to read. |
| A wrong password vs. tampering can be told apart | Both fail with the same `decrypt-failed`. |
| A secret is saved that can never be read back | `save` encodes the secret, decodes it with the same decoder an unlock uses and derives the address from that, before anything is stored; only known fields are encrypted. |
| Secrets leak through errors or logs | Vault and store errors carry fixed per-code messages and no `cause`; signing errors are fixed texts that name a rule or field, never a value (the encoder's own messages are not passed on); the CLI's messages are fixed texts, and everything it prints (messages, the transaction summary, JSON results) has characters outside printable ASCII escaped; the library logs nothing (warnings of xrpl.js, which quote the input, are switched off while it is called) and opens no network connection. |
| A malicious backup imports a key for another address | A backup is imported only after it decrypts with the given password and the secret derives the backup's address. |
| A lost update overwrites a newer record | Password change uses compare-and-swap (`conflict` on a stale record) and verifies the new container opens before it replaces the old one. |
| A partial write corrupts the vault file | Write to a temporary file (mode 0600), fsync, rename, then fsync the directory (POSIX). Windows sharing violations during the rename are retried. |
| Two processes overwrite each other's changes | Every write holds an exclusively created lock file with a random token, refreshed while held; only a lock untouched for 15 s is broken, by moving it aside (a live lock moved by mistake is put back). Before replacing the file a writer checks that its token is still in the lock and the file is byte-for-byte what it loaded; otherwise it fails with `conflict` and writes nothing. The same check runs before every retry of the swap. Reads take no lock: the file is replaced atomically (on Windows readers yield briefly to a writer, because an open file cannot be replaced). |
| A "sign this text" request is replayed as a transaction signature | Every ledger signing payload in xrpld (transactions `STX\0`, multi-signatures `SMT\0`, payment channel claims `CLM\0`, batches `BCH\0`, sponsor and counterparty signatures, validations, proposals, manifests) starts with three ASCII letters and a NUL. `signMessage` signs only a non-empty string without NUL and without lone UTF-16 surrogates (arrays and other objects are refused, not coerced), and nothing else verifies. |
| A message result claims another signer | `verifyMessage` requires the key to control `address`, or without one the result's `signerAddress`; with neither it is false. Only canonical key and signature encodings are accepted. |
| A transaction for another account is signed | `signTransaction` refuses a transaction whose `Account` is not the signer's classic address or its untagged X-address, and one that already has `TxnSignature` or `Signers`; `SigningPubKey` is always the signer's. A wallet whose key is not the master key of its own address is refused. |
| A vault file edited by hand loses a record | A file that names a key twice (two `records` blocks, one address twice) is refused with `invalid-container` and left untouched; without that the JSON parser would keep the last entry and the next write would erase the other. |
| The signer silently fetches data from the network | Signing is offline only; a transaction without `Fee`, `Sequence` or `LastLedgerSequence` (or with `null` there) is refused rather than filled. |
| A signed blob is held back and submitted much later | `LastLedgerSequence` is required and must be a valid ledger index; the caller chooses the window. |
| A prepared transaction burns XRP in fees | `Fee` above 1 XRP is refused unless the caller raises `maxFeeDrops`. |
| The signed transaction differs from the one that was reviewed | The XRPL encoding skips some unknown keys and reads many values leniently. The library reads the input once into its own plain deep copy (objects and arrays alike, each property once), runs xrpl.js `validate`, encodes, decodes again and compares: every key given must be present, none added, every value the same (up to hex case, equal decimal numbers, untagged X-addresses, a tagged X-address `Destination`, a standard currency code in hex, an all-zero `EmailHash`, and informational path-step fields); otherwise nothing is signed. `inspectTransaction` returns the encoded form for review, and a signed blob must decode to exactly that form plus the signature. The vault signer takes its copy before the password prompt and signs that copy, so the object cannot change between the check and the signature; the CLI `sign-tx` prints that form (every field, flags decoded, non-printable characters escaped) and asks for confirmation unless `--yes`. |
| Weak randomness for new keys | 128 bits from `crypto.getRandomValues`; the library fails instead of falling back when Web Crypto is missing. |
| Secrets on the command line, screen or shell history | The CLI never takes secrets as arguments and refuses surplus arguments; typed secrets and passwords are read from the terminal without echo, also when stdin is redirected; `reveal` and `remove` need `--yes`; `export-backup` never replaces an existing file. |

## Out of scope

- A compromised device, runtime, browser extension or dependency: code
  running in the same process can read the secret while it is decrypted.
- Memory forensics: JavaScript strings cannot be wiped. Byte buffers the
  library owns are zeroed (including private keys and chain codes of BIP-32
  nodes); strings, big-integer scalars and copies made inside dependencies
  (for example the entropy copy in `Wallet.fromEntropy`) are not under its
  control.
- Weak passwords beyond the minimum length.
- Unicode normalisation of passwords: they are used as typed, for format
  compatibility with the Lending Network web app.
- Revoking old containers: after a password change, earlier copies and
  backups still open with the old password.
- Cross-application replay of message signatures: messages carry no
  application prefix; verifiers must bind the text to their own purpose.
- Signing domains without a hash prefix (validator list blobs, cross-chain
  witness attestations, the peer handshake): an account key must not be
  used in those roles.
- The ledger state of an account: `verifyMessage` proves a signature by the
  master key and does not know whether that key is disabled or a regular
  key is set.
- Regular keys and multi-signing.
- The content of transactions beyond the rules above, including `NetworkID`,
  which network an address belongs to, and how far ahead
  `LastLedgerSequence` is: the caller decides what is signed.
- Deleting records: `remove` needs no password, like deleting the file.
- Availability of the file store under faults: one unacceptable record makes
  the whole file unreadable until it is repaired by hand, a writer that
  cannot get the lock in 20 s fails, and a writer whose lock was broken
  fails with `conflict`.
- A process paused between its final check and the rename of the vault file
  (a window of a few system calls, re-checked before every retry on
  Windows) while another process breaks its lock.
- Write throughput on Windows while other processes read the vault in a
  tight loop.
- File permissions on Windows: modes 0600/0700 apply on POSIX only.
- Environment variables used for CLI automation are visible to the same
  user's processes; use them only on trusted machines.
