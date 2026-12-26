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
| Secrets leak through errors or logs | Vault and store errors carry fixed per-code messages and no `cause`; signing errors are fixed texts that name a rule or field, never a value (the encoder's own messages are not passed on); the CLI's messages are fixed texts, and everything it prints (messages, the transaction summary, JSON results) has characters outside printable ASCII escaped; the library logs nothing and opens no network connection. xrpl.js warnings are suppressed where `console.warn` can be replaced. Callers who require suppression can set `requireSilentWarnings: true` or pass the CLI flag `--require-silent-warnings` to refuse inspection or signing before xrpl.js can warn. |
| A malicious backup imports a key for another address | A backup is imported only after it decrypts with the given password and the secret derives the backup's address. |
| A lost update overwrites a newer record | Password change uses compare-and-swap (`conflict` on a stale record) and verifies the new container opens before it replaces the old one. |
| A partial write corrupts the vault file | Write to a temporary file (mode 0600), fsync, rename, then fsync the directory (POSIX). Windows sharing violations during the rename are retried. |
| A failed export leaves an incomplete backup file | The CLI writes the backup to a temporary file next to the output path (mode 0600), flushes it and then gives it the name with a hard link, which never replaces a file and never follows a symlink. A destination that cannot publish the hard link is refused, so a failed export leaves nothing under an unused destination name. |
| A file is larger than it reports, or never ends | The vault file and the CLI's input files are read through a limit (4 MiB and 1 MiB) that is applied to the reading itself, so a file that grows after its size was checked, or reports no size, is refused once the limit is passed. On POSIX they are opened in nonblocking mode and the type is checked on the open handle. A FIFO or device is refused. The lock path is checked before it is read. |
| Two processes overwrite each other's changes | Each writer atomically publishes a lock directory containing a unique owner marker and refreshes the marker while it holds the lock. Release removes only that marker, then removes the directory if it is empty. A newly acquired directory already contains a different marker, so a previous holder cannot remove it during release. A lock untouched for 15 s may be moved aside and is never put back. Before replacing the file a writer checks that its token is still in the lock and the file is byte-for-byte what it loaded; otherwise it fails with `conflict` and writes nothing. The same check runs before every retry of the swap. The check and the rename are two steps, so each writer keeps its temporary file in a folder of its own, and a writer that takes the lock renames every such folder and removes the file in it before it reads the vault. A writer that stalled after its check until its lock was broken then has nothing to rename and fails with `conflict`; if its rename came first, its change is read. On Windows the folder rename stops it: the path is gone, and Windows refuses to rename a folder while a file in it is open, which covers a rename that is under way. Elsewhere a rename that is under way goes on inside the moved folder, and the removal of the file settles it. The file is not removed under its old name, because on Windows a removal by name follows a file that is renamed over the vault in between. A write is refused when the directory cannot be listed, such a folder cannot be moved or (off Windows) its file cannot be removed. Reads take no lock: the file is replaced atomically (on Windows readers yield briefly to a writer, because an open file cannot be replaced). |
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
  cannot get the lock in 20 s fails, a writer whose lock was broken fails
  with `conflict`, and no write goes through while the folder of another
  writer cannot be moved (on Windows, while a stalled writer has its
  temporary file open). The lock is refreshed through the thread pool of
  Node.js: a process that keeps the pool busy for longer than 15 s (many
  key derivations at once) can lose its lock, and its write then ends with
  `conflict`.
- Mixing file-store writers built with the lock-file protocol and the
  lock-directory protocol. Upgrade all writers of a shared vault together.
- File systems on which a rename or a removal is not atomic, a directory
  listing is not current for every client, or (Windows) a folder can be
  renamed while a file in it is open in another process, as some network
  shares allow: the lock of the file store relies on all of these.
- Another user who can create, rename or replace entries in the directory
  of the vault. That user can remove or replace the vault itself. The same
  access lets them stop every write (a folder or a lock file the store
  cannot move) and, by putting a symlink in the place of a leftover
  folder, make the store remove a file named `next` in another directory.
  Keep the vault in a directory that only its owner can write to.
- One vault opened under two names that the file system takes for the same
  file but that differ in more than letter case and Unicode composition (a
  Windows short name, a trailing dot, a hard link): each name gets its own
  lock directory.
- A runtime in which `console.warn` cannot be replaced (a frozen console,
  as in hardened JavaScript environments): with the default signing options,
  xrpl.js prints its warnings there. They are about the transaction that is being signed (in the
  pinned xrpl.js 4.6.0, remarks on the `MPTokenMetadata` of an
  `MPTokenIssuanceCreate` or `VaultCreate`), never about a key or a
  password. The library itself logs nothing there either.
- Write throughput on Windows while other processes read the vault in a
  tight loop.
- File permissions on Windows: modes 0600/0700 apply on POSIX only.
- Environment variables used for CLI automation are visible to the same
  user's processes; use them only on trusted machines.
