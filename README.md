<p align="center">
  <img src=".github/assets/banner.svg" alt="network-wallet-core: headless XRPL keystore. Generate, encrypt and sign offline." width="100%">
</p>

<p align="center">
  <a href="https://github.com/XRPL-Lending-Network/network-wallet-core/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/XRPL-Lending-Network/network-wallet-core/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B1326"></a>
  <a href="LICENSE"><img alt="License: ISC" src="https://img.shields.io/badge/license-ISC-5EEAD4?style=flat-square&labelColor=0B1326"></a>
  <img alt="Node 22 or newer" src="https://img.shields.io/badge/node-%3E%3D22-5EEAD4?style=flat-square&labelColor=0B1326">
  <img alt="ESM only" src="https://img.shields.io/badge/module-ESM-60A5FA?style=flat-square&labelColor=0B1326">
  <img alt="TypeScript types included" src="https://img.shields.io/badge/types-included-60A5FA?style=flat-square&labelColor=0B1326">
  <img alt="Opens no network connection" src="https://img.shields.io/badge/network-none-F8FAFC?style=flat-square&labelColor=0B1326">
</p>

<p align="center">
  <a href="#install">Install</a> &nbsp;|&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;|&nbsp;
  <a href="#signing-rules">Signing rules</a> &nbsp;|&nbsp;
  <a href="#cli">CLI</a> &nbsp;|&nbsp;
  <a href="#formats">Formats</a> &nbsp;|&nbsp;
  <a href="#limits">Limits</a> &nbsp;|&nbsp;
  <a href="docs/threat-model.md">Threat model</a>
</p>

# Network Wallet Core

`network-wallet-core` is headless XRPL key management: generate or import an account, keep its secret
encrypted at rest, and sign transactions and messages offline. No UI, no
network access, no telemetry.

| Capability | Details |
| --- | --- |
| Generate | Ed25519 (default) or secp256k1 family seeds from 128 bits of Web Crypto randomness. |
| Import | Family seed, BIP-39 mnemonic (English word list, optional passphrase, path `m/44'/144'/0'/0/0`), raw hex private key, or Xaman Secret Numbers (XLS-12). |
| Store | AES-256-GCM under a key derived with PBKDF2-SHA-256 (600,000 iterations), with a fresh salt and IV per encryption and the address bound as additional data. Only the encrypted container is persisted. |
| Sign | Prepared transactions (`tx_blob` + hash, identical to xrpl.js) and UTF-8 messages, with a verifier for message signatures. |
| Backup | A single JSON file with the encrypted container; it is checked to decrypt and to control its address before it is imported. |
| Stores | IndexedDB (browser), a JSON file (Node), or memory (tests). |

The code comes from the browser wallet of the XRPL Lending Network web app
(<https://xrpl-lending.network>) and keeps its formats byte for byte: a backup
exported there opens here, and the other way round.

<p align="center">
  <img src=".github/assets/how-it-works.svg" alt="How it works: a secret is imported or generated, encrypted with PBKDF2 and AES-256-GCM, stored as ciphertext, and unlocked only to sign offline." width="100%">
</p>

## Install

```sh
npm install network-wallet-core
```

Node 22 or newer. In the browser, any environment with Web Crypto and
IndexedDB. The package is ESM-only.

| Entry point | Use it in | Adds |
| --- | --- | --- |
| `network-wallet-core` | browser, Node | vault, secrets, signing, IndexedDB and memory stores |
| `network-wallet-core/node` | Node | everything above plus the JSON file store |

## Quick start

```ts
import { createFileStore, createSeedVault, createVaultSigner, generateLocalWalletSecret } from "network-wallet-core/node";

declare function askUserForPassword(): Promise<string>;

// A relative path is resolved once, here; later directory changes do not move the vault.
const vault = createSeedVault(createFileStore("./vault.json"));

const secret = await generateLocalWalletSecret();
const { address } = await vault.save(secret, "a long password");

const signer = createVaultSigner(vault, address, () => askUserForPassword());
const { tx_blob, hash } = await signer.signTransaction({
  TransactionType: "AccountSet",
  Account: address,
  Fee: "12",
  Sequence: 1,
  LastLedgerSequence: 1000,
});
// Submit tx_blob with any client, e.g. xrpl.js `client.submit(tx_blob)`.
```

In the browser, import from `network-wallet-core` and use
`createIndexedDbStore()`. The package's types compile in a Node project
without TypeScript's DOM library.

`signTransaction`, `inspectTransaction` and the vault signer take a
`PreparedTransaction`: any xrpl.js transaction with `Fee`, `Sequence` and
`LastLedgerSequence` required and `Account` optional; each transaction type
keeps the fields xrpl.js declares for it. The vault signer reads the
transaction and its options once, when it is called, and checks them before
it asks for the password. What it signs after the prompt is that copy: a
transaction that cannot be signed never causes a password prompt, and a
change made to the object while the user types has no effect.

`vault.withWallet(address, password, use)` decrypts the secret only for the
duration of `use` and drops it afterwards. Do not keep the wallet object
outside the callback.

## Signing rules

<p align="center">
  <img src=".github/assets/signing-pipeline.svg" alt="Signing pipeline: plain deep copy, signing rules, xrpl.js validate, encode, decode, compare with the input, then sign. Any difference means nothing is signed." width="100%">
</p>

- Signing is offline: the transaction must already have `Fee` (a string of
  drops), `Sequence` and `LastLedgerSequence` (integers). Prepare it with
  `client.autofill(tx)` from xrpl.js or your own node, then sign. `null` counts
  as missing. The caller chooses the `LastLedgerSequence` window.
- A `Fee` above 1 XRP is refused unless `maxFeeDrops` allows it.
- `Account` must be the signer's classic address, or its X-address without a
  tag; when it is missing, the signer's address is used. Only the master key
  signs; regular keys and multi-signing are not supported, and a wallet
  whose key is not the master key of its own address (xrpl.js builds a
  regular-key wallet that way) is refused. A transaction that already has
  `TxnSignature` or `Signers` is refused; `SigningPubKey` is always the
  signer's.
- The transaction must be plain JSON data: no getters, class instances or
  inherited keys, in objects and in arrays, and no array with holes or with
  properties of its own. The library reads every property once and works on
  its own deep copy. A key whose value is `undefined` is absent, at any
  depth, as it is in JSON. The transaction must pass xrpl.js `validate` for
  its type.
- What is signed is what was given. The XRPL binary encoding is lenient: it
  skips keys it does not know when they do not start with a capital letter
  (`amount`, `__proto__`, a look-alike starting with an invisible character)
  and reads values loosely (`"0x10"` as an amount, `"9e8"` as the number 9,
  odd-length hex with the last digit dropped, an empty string as the all-zero
  account). So the encoded transaction is decoded again and compared with the
  input: every key must be there, none may have been added, and every value
  must be the same. Allowed differences: hex letter case, equal decimal
  numbers (`"10.0"` for `"10"`), a 64-bit integer field given as shorter hex
  (`"740"` for `"0000000000000740"`), an untagged X-address for its classic
  address, a tagged X-address in `Destination` (it becomes `Destination` +
  `DestinationTag`), a three-character currency code given in its 160-bit
  hex form, an all-zero `EmailHash` (which clears it and is decoded as the
  empty string), and rippled's informational `type` / `type_hex` in path
  steps. Top-level `null` fields count as absent. Anything else: nothing is
  signed.
- Values are given the way the ledger's JSON writes them, even where the
  xrpl.js types allow more. `Flags` is a number, not an object of names
  (`client.autofill` converts it). A field that is a number in the ledger
  format is a number (`OfferSequence: 10`, not `"10"`); a 64-bit field is a
  hex string (`AssetPrice: "740"`, not the number 1856). Decimal strings
  start with a digit: `"0.5"`, `"1.0"` and `"1E+2"` are accepted, `".5"`,
  `"1."` and `"+1"` are not. An MPT amount is a whole number: `"10"`, not
  `"10.0"`.
- A transaction with the inner batch flag (`tfInnerBatchTxn`) at its top
  level is refused: such a transaction is signed as part of its `Batch`,
  where the flag is carried as given.
- The transaction may be an object made in another JavaScript context (an
  iframe, a worker, a `vm` context), as long as it is plain data there.
- `inspectTransaction(address, tx)` runs every one of these checks without a
  key and returns the transaction as it will be encoded (X-addresses
  expanded, values canonical). Show that, not the input object, to whoever
  approves. It accepts exactly the transactions `signTransaction` signs, and
  the signed blob decodes to what it returned plus the signature fields;
  `signTransaction` refuses to return a blob for which that does not hold.
- Signing runs in one synchronous step. xrpl.js validation and encoding take
  a few milliseconds per kilobyte, so a transaction near the ledger's size
  limit blocks for seconds.
- The library does not check `NetworkID` or which network an address belongs
  to, and it does not judge the content of a transaction. Fields the XRPL
  protocol itself leaves outside the signature (for example `BatchSigners`)
  are carried as given.
- xrpl.js warnings can include transaction input. The library suppresses
  them when it can replace `console.warn`. Set `requireSilentWarnings: true`
  to reject inspection and signing if suppression is unavailable.
- `signMessage` signs only a non-empty string without NUL and without lone
  UTF-16 surrogates. Every ledger signing payload (transactions `STX\0`,
  multi-signatures `SMT\0`, payment channel claims `CLM\0`, batches `BCH\0`,
  and the others in xrpld's hash prefix list) starts with three letters and a
  NUL, so a message signature can never double as one of them.
- `verifyMessage(result, address)` is true only when the key controls
  `address` (or, without `address`, the result's own `signerAddress`; with
  neither it is false) and key and signature are in their canonical form. It
  proves that the master key of that address signed the text. It does not
  consult the ledger: an account that disabled its master key still verifies.
  The vault signer checks a message before it asks for the password.

## Importing secrets

- A family seed uses the algorithm its encoding names: `sEd...` is Ed25519,
  any other `s...` is secp256k1 (as in rippled). xrpl.js `Wallet.fromSeed`
  defaults to Ed25519 for both; for an `s...` seed used that way pass
  `algorithm: "ed25519"`. `save` returns the address: compare it with the
  account you expect before funding it. Text that is not a seed is refused
  when it is imported.
- A raw hex key without a prefix is secp256k1; `ED` + 64 hex digits is
  Ed25519.
- A mnemonic is 12, 15, 18, 21 or 24 words from the English BIP-39 word
  list. Other word lists are not supported: such a phrase is refused with
  `invalid-secret` when it is imported. The whole secret, with the
  passphrase, must fit into 4,096 bytes of JSON; a longer passphrase is
  refused the same way, and so is a passphrase that is not well-formed text
  (a lone UTF-16 surrogate).
- Xaman Secret Numbers are stored as the family seed they encode, so
  `reveal` shows that seed, not the eight groups.
- Importing a secret for an address that is already stored needs
  `overwrite` and replaces what `reveal` shows: a hex key imported over a
  mnemonic leaves only the hex key.
- `reveal` shows a mnemonic's passphrase on a second line as a JSON string
  (`passphrase: "..."`), so spaces at its ends are visible.

## Errors

| Code | Meaning |
| --- | --- |
| `decrypt-failed` | Wrong password, or the container was changed. |
| `invalid-container` | A container, backup, vault file or address is not in the expected form. |
| `invalid-secret` | The secret is not a valid seed, mnemonic, key or Secret Numbers. |
| `exists` | A record for this address is already stored. |
| `not-found` | No record for this address. |
| `conflict` | The record changed since it was read; retry. |
| `storage-unavailable` | The store or Web Crypto could not do the work. |
| `unsupported-version` | The browser database was upgraded by a newer version of the application. |
| `weak-password` | The new password is too short, empty or not well-formed text. |

Vault and store failures are `SeedVaultError` with one of the codes
`decrypt-failed`, `invalid-container`, `invalid-secret`, `exists`,
`not-found`, `conflict`, `storage-unavailable`, `unsupported-version`,
`weak-password`. Their
messages are fixed per code and never contain the password, the secret, key
material or ciphertext, so they are safe to log. A new password that is not
a non-empty, well-formed string is `weak-password` (on unlock a wrong-typed
password is `decrypt-failed`, like any wrong password); an address that is
not a classic address string is `invalid-container`. Functions handed
something that is not the documented type at all (for example `null` for a
store record or a secret) fail with one of these codes as well; an exception
thrown by the caller's own code (a callback, a getter) passes through.
`createSeedVault` refuses something that is not a store with
`storage-unavailable`. The signing functions and `createVaultSigner` throw
a plain `Error` with a fixed text for a wallet, vault, address or password
provider of the wrong kind.
`storage-unavailable` from `save` or `importBackup` after the store accepted
the write means the read-back check failed and the state is unknown. For a
new address, `has` settles it: the record is there or it is not. For an
overwrite `has` is true either way, so compare `exportBackup(address)` with
the backup you expect, or open the record with the new password, and keep
the earlier backup until that succeeded.

`code` is an own property of the error object. A structured clone
(`postMessage` to a worker or a frame) keeps the message and drops `code`,
so send the code as a separate field when an error crosses that boundary.

`remove` succeeds for the call that deleted the record; a second call, also
one that overlaps the first, gets `not-found`. Custom stores must check and
delete in one atomic step (see `SeedVaultStore.remove`).

Signing input that breaks the rules above throws a plain `Error` with a fixed
text that names the rule or the field (for example "The transaction has no
LastLedgerSequence") and never quotes a value from the input. The texts do
not say which field of a refused transaction differed: compare the input
with `inspectTransaction`'s rules above.

## CLI

```sh
npx network-wallet-core generate
npx network-wallet-core import --type mnemonic       # words typed without echo
npx network-wallet-core list
npx network-wallet-core sign-tx rXXXX prepared-tx.json
npx network-wallet-core sign-message rXXXX "hello"
npx network-wallet-core export-backup rXXXX --out backup.json
npx network-wallet-core import-backup backup.json
```

Run `npx network-wallet-core --help` for all commands.

| Environment variable | Purpose |
| --- | --- |
| `NETWORK_WALLET_CORE` | Path of the vault file (default `~/.network-wallet-core.json`). |
| `NETWORK_WALLET_CORE_PASSWORD` | Password, for automation. |
| `NETWORK_WALLET_CORE_NEW_PASSWORD` | New password for `change-password`. |
| `NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE` | BIP-39 passphrase for `import --type mnemonic`. |
| `NETWORK_WALLET_CORE_NO_PROMPT` | Set to `1` to fail instead of asking on the terminal. |

- The vault file defaults to `~/.network-wallet-core.json` (`--vault` or
  `NETWORK_WALLET_CORE` to change it). A symlink or a non-regular file there is
  refused.
- Passwords and typed secrets are read from the terminal without echo, also
  when stdin is redirected (on Windows from the console). A typed secret is
  one line; text pasted after the first line break is discarded. A line typed with
  control keys in it (arrows, Tab, Escape) is refused rather than stored
  without them. Secrets are never accepted as command-line arguments;
  surplus arguments are refused. So are options a command does not read
  (`list --out file`) and an option given twice; options are checked before
  the vault is opened or any input is read. An empty `--vault` or an empty
  `NETWORK_WALLET_CORE` is refused, so an unset variable in a script never
  selects another vault. A transaction or message file that names a key
  twice is refused. An input file (`sign-tx`, `verify-message`,
  `import-backup`) must be a regular file of at most 1 MiB; reading stops
  at that limit whatever size the file reports, and a FIFO or a device is
  refused without waiting for it. When the reader of the output goes away
  (`list | head`), the CLI stops without a message, with exit status 141.
- For automation set `NETWORK_WALLET_CORE_PASSWORD` (and
  `NETWORK_WALLET_CORE_NEW_PASSWORD` for `change-password`) and pipe the secret
  into `import`. A mnemonic's BIP-39 passphrase is read from
  `NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE` when that is set, and otherwise
  asked for when the words are typed (not when they are piped); without it
  the words restore another account, so compare the printed address.
  `NETWORK_WALLET_CORE_NO_PROMPT=1` makes the CLI fail instead of asking on
  the terminal. Environment variables are visible to other
  processes of the same user.
- `import --type seed --algorithm ed25519|secp256k1` overrides the algorithm
  a seed's encoding names (see "Importing secrets").
- `sign-tx` prints the transaction as it is encoded and signed (every field,
  the transaction's own flags spelled out, anything outside printable ASCII
  escaped) and asks for confirmation; `--yes` skips the question. `--max-fee <drops>` raises the
  1 XRP fee limit. `--require-silent-warnings` refuses to inspect or sign
  if xrpl.js warnings cannot be suppressed. The CLI still prints its own
  transaction preview for review.
- `reveal` and `remove` need `--yes`. `remove` asks no password (anyone who
  can run it can delete the file as well).
- `export-backup` writes and flushes a temporary file next to the destination.
  A hard link publishes the complete backup without replacing an existing
  file. Choose a destination that supports hard links. A crash before
  publication can leave the temporary file behind.
- `verify-message` prints the address the signature was checked against
  (`--address`, otherwise the one the file names) and the message.
- Error messages are fixed texts: they do not repeat file contents, paths or
  arguments. Everything printed has characters outside printable ASCII
  escaped (`\uXXXX`), on stdout inside JSON strings, where it parses back to
  the same text.

## Formats

Encrypted container (version 1):

```json
{
  "cipher": "AES-256-GCM",
  "ciphertext": "<base64, ciphertext + 16-byte tag>",
  "iterations": 600000,
  "iv": "<base64, 12 bytes>",
  "kdf": "PBKDF2-SHA-256",
  "salt": "<base64, 16 bytes>",
  "version": 1
}
```

The AES-GCM additional data is `xrpl-seed-vault:v1:<classic address>`, so a
container moved to another address does not decrypt. The plaintext is the JSON
of the secret (`{"v":1,"kind":"seed","seed":"..."}`, `"mnemonic"` with
`passphrase` and `words`, or `"hex"` with `privateKey`). Containers must have
exactly these keys; iterations must be within 600,000..10,000,000.

A backup file is `{"format":"xrpl-seed-vault-backup","version":1,"address":"r...","container":{...}}`
(at most 16 KiB; other top-level keys are ignored).
`test/fixtures/backup-v1.json` in the repository is a pinned example
(throwaway key, password `fixture password, not secret`); the test suite
fails if it stops opening.

The Node vault file is
`{"format":"xrpl-seed-vault-file","version":1,"records":{"r...":{...}}}`
(at most 4 MiB, exactly these top-level keys, records keyed by classic
address). The file is checked as a whole: one unacceptable record makes
every operation fail with `invalid-container` instead of being skipped. So
does a key that appears twice anywhere in the file (two `records` blocks,
one address twice): only the last would be read, and the next write would
erase the other. A backup that names a key twice is refused as well. A
write that would take the file past the limit fails with
`storage-unavailable` and changes nothing.

## Limits

- JavaScript strings are immutable: dropping a secret lets it be collected but
  does not erase the memory it used. Byte buffers the library owns (decrypted
  plaintext, entropy, BIP-39 seed, private keys and chain codes of BIP-32
  nodes, raw hex key bytes, piped CLI input) are zeroed; strings, big-integer
  scalars and copies made inside dependencies are not under its control.
- The password is the only protection of a stolen container. Use a long one;
  `save` and `changePassword` refuse fewer than 8 characters unless
  `allowWeakPassword` is set, and always refuse an empty one or one with a
  NUL character (PBKDF2 ignores NUL characters at the end of a password, so
  such a password would be shorter than it looks). Passwords are
  used as typed, without Unicode normalisation (as in the web app), so the
  same visible password entered in a different normalisation form will not
  decrypt.
- Changing the password does not revoke older copies of the container
  (backups, the `previous` value `changePassword` returns): they still open
  with the old password.
- File store: each writer publishes a lock directory at `<file>.lock` with
  a unique owner marker already inside. The writer refreshes its marker
  while it works. It releases the lock by removing its marker and the
  empty directory. A later owner's nonempty lock survives that removal.
  Locks untouched for 15 seconds (or dated that far in the future) may
  be moved aside. A writer keeps its temporary file in a folder of its own,
  `<file>.<12 hex>.tmp/`. A writer that gets the lock first renames every
  such folder it finds, removes the file in it and then reads the vault.
  Before replacing the file a writer checks that the lock and the file are
  still what it saw, and fails with `conflict` otherwise. A writer that
  stalls after that check until its lock is broken finds its folder moved
  and its file gone, has nothing left to rename and fails with `conflict`
  as well, so a broken lock does not make it overwrite another writer's
  records. Retry on `conflict`. Upgrade all processes that write the same
  vault together because earlier builds use a different lock protocol.
  A write fails with `storage-unavailable` when the directory
  cannot be listed, such a folder cannot be moved or, off Windows, the
  file in it cannot be removed. On Windows a folder cannot be moved for as
  long as a stalled writer has its temporary file open. A writer that cannot get the lock within 20 seconds fails with
  `storage-unavailable`. The lock has no queue: a waiting writer that sees
  one process take the lock again and again tries without pausing for a
  second and so gets its turn, but under heavy contention a single write
  can still take several seconds. A lock left by a killed writer holds the
  next writer up for about 15 seconds. Every
  write reads, checks and rewrites the whole file, so the cost of one write
  grows with the number of records (about 30 ms at 1,000 and 85 ms at
  5,000 on a laptop SSD) and loading thousands of records one at a time is
  slow. A write also lists the directory of the vault, which costs about
  8 ms more with 20,000 other files in it; a vault is best kept in a folder
  of its own. Unexpected entries at `<file>.lock`, such as a FIFO or a
  directory with unrelated files, are refused. Reads take no lock and create nothing. An
  operation that cannot add a record (`remove`, a password change) creates
  no folders. On Windows
  a file cannot be replaced while it is open, so readers wait briefly while
  a live writer holds the lock and writers retry the swap for up to 5
  seconds; processes that poll the vault in a tight loop still slow writers
  down. If a process stops while preparing its lock, it can leave an
  unpublished `<file>.<12 hex>.claim` directory. Only the public
  `<file>.lock` path gates access to the vault.
  A leftover `<file>.<12 hex>.tmp` folder is moved and removed by the
  next write. What stays behind under `<file>.<12 hex>.stale` is removed
  once it is older than a minute, and so is a temporary file left by a
  version before 1.0.2, except on Windows, where such a file has to be
  removed by hand. Keep nothing of your own under such names. The name of the vault
  is compared without regard to letter case and Unicode composition there,
  so two vaults whose names differ only in those should not share a
  folder: a writer of one would get `conflict` from a writer of the other.
  A vault whose file name is longer than 236 bytes can be read and not
  written. Keep the vault in a directory that only its owner can write to:
  another user who can create or swap entries there can stop every write,
  and can make the store remove a file named `next` in another directory.
  The lock relies on renames and removals that are atomic and a directory
  listing that is current, as on a local disk; a network share may not
  give that. File mode 0600 applies on POSIX, and 0700 to a
  directory the store creates itself; on Windows the file inherits the
  folder's access rules.
- IndexedDB store: it uses the same database name as the web app, so on the
  web app's own origin both see the same records. Fields another version of
  the app keeps next to a container are preserved. The store opens database
  version 1. If an application raises the version, clients still on this
  library get `unsupported-version` until they are updated; the data is not
  touched. Ship the new client before, or together with, the upgrade. An
  open request the browser never answers fails with `storage-unavailable`
  after 15 seconds.
- Message signatures are plain signatures over the UTF-8 text, with no
  application prefix: a verifier must check that the text names its own
  purpose (domain, nonce, expiry), or a signature collected for one service
  can be shown to another. Do not use an account key as a validator,
  validator-list publisher or cross-chain witness key: those roles sign
  payloads without a hash prefix.
- Dependencies: the five direct ones (`xrpl`, `ripple-keypairs`,
  `@noble/curves`, `@scure/bip32`, `@scure/bip39`) are pinned to exact
  versions, but they bring their own dependencies through version ranges
  (`ripple-binary-codec`, `ripple-address-codec`, `@xrplf/isomorphic`,
  `@noble/hashes`, `@scure/base`, `bignumber.js`, `ws` and others). Commit a
  lockfile in your application. Importing `xrpl` loads its client code, but
  this library opens no connection.

## Development

```sh
npm install
npm test
npm run typecheck
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Security

See [SECURITY.md](SECURITY.md) for reporting and
[docs/threat-model.md](docs/threat-model.md) for what the library protects
against and what it does not.

## License

[ISC](LICENSE), the same license as xrpl.js.
