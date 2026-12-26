# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

- File store: publish a lock directory with a unique owner marker. A delayed
  release can remove its own marker and an empty directory only. Upgrade
  all processes that write the same vault together.
- CLI: publish backups only after flushing a temporary file. The temporary
  name is independent of the destination name. If the destination cannot
  create a hard link, export fails without creating a partial backup.
- Add `requireSilentWarnings` to transaction inspection and signing, and
  `--require-silent-warnings` to `sign-tx`. When requested, the command
  refuses to proceed if xrpl.js warnings cannot be suppressed.

## [1.0.2] - 2026-12-26

Fixes from an external review of 1.0.1. Formats are unchanged.

### Fixed

- File store: a writer checked its lock and then renamed its temporary file
  over the vault, in two steps. A writer that stalled between them for
  longer than 15 seconds could lose its lock, and then replaced the file of
  the writer that had taken over, so a record reported as stored was lost.
  A writer now keeps its temporary file in a folder of its own
  (`<file>.<12 hex>.tmp/`), and a writer that gets the lock renames every
  such folder and removes the file in it before it reads the vault. The
  late writer has nothing left to rename and fails with `conflict`. A
  write fails with `storage-unavailable` when the directory cannot be
  listed, such a folder cannot be moved or, off Windows, the file in it
  cannot be removed. Every program that writes a vault has to use 1.0.2
  for this: a writer of an earlier version is not held back.
- File store, Windows: a temporary file older than a minute was taken for
  a leftover and removed. Windows removes what the name pointed to when
  the call began, so if the writer of that file was alive after all and
  renamed it over the vault at that moment, the vault itself was deleted.
  No file that a writer may still rename is removed under its name any
  more.
- File store: a waiter that moved a live lock aside by mistake put it back,
  however long ago it had moved it, so a lock could return after another
  writer had taken over. A lock that was moved is no longer put back; its
  holder fails with `conflict`.
- File store and CLI: the size of a file was checked before it was read,
  and the read had no limit of its own. A file that grew after the check,
  or one that reports no size, was read whole. Reading stops one byte past
  the limit: 4 MiB for the vault file, 1 MiB for an input file of the CLI.
- File store: a FIFO in place of the lock file made every write wait
  without limit. It is refused at once, like a directory there.
- CLI: a FIFO given as an input file made `sign-tx`, `verify-message` and
  `import-backup` wait for a writer. It is refused without waiting.
- CLI: `export-backup` wrote straight into the output file. A write that
  failed half way left an incomplete file under that name, and the next
  export to the same name was refused. The backup is written to a
  temporary file, flushed to disk and only then given its name; a failed
  export leaves nothing behind.

### Changed

- File store: the temporary file of a write is `<file>.<12 hex>.tmp/next`.
  It was the file `<file>.<12 hex>.tmp`. A leftover folder is removed by
  the next write whatever its age. A temporary file left by an earlier
  version is removed once it is older than a minute, as before, except on
  Windows, where it is left for the user to remove.
- File store: a folder made under another spelling of the vault's name
  (letter case, Unicode composition) counts as the vault's own, since a
  file system may open one file under both (letter case on Windows and
  macOS, composition on macOS). Two vaults whose names differ only in
  that should not share a directory.
- File store: a vault whose file name is longer than 236 bytes is not
  written (it was 238), and the write is refused before anything is
  created.
- The threat model names the case in which warnings of xrpl.js are printed
  (a console that cannot be changed), which the README already described,
  and lists what the lock of the file store relies on.

## [1.0.1] - 2026-12-24

Fixes from a second independent review of 1.0.0. Formats are unchanged.

### Fixed

- The vault signer read the transaction and its options twice, before and
  after the password prompt, and signed the second reading. It now reads
  them once, when it is called, and signs that copy under the fee limit
  given at the call.
- A vault file that names a key twice (two `records` blocks, one address
  twice) was accepted; the earlier entry was ignored and erased by the next
  write. Such a file is now refused with `invalid-container` and left
  untouched. A backup that names a key twice is refused as well.
- Arrays in a transaction were not held to the plain-data rule: an element
  with a getter, an instance of a class that extends `Array`, an array with
  its own iterator. They are refused; arrays are read by index, each
  element once.
- `inspectTransaction` and `signTransaction` did not accept the same
  transactions. Both now refuse the inner batch flag at the top level and
  an MPT amount written with a decimal point, and a signed blob must decode
  to exactly what inspection returns plus the signature.
- A wallet built from a regular key with the master account's address was
  accepted by `signTransaction` and `signMessage`. It is refused.
- `verifyMessage` read `message` twice; it reads each field once.
- Secret Numbers given as an array with missing rows were accepted, the
  missing rows counted as zeros. They are refused.
- Signing failed in a runtime where `console.warn` cannot be replaced.
- A password with a NUL character was accepted, although PBKDF2 ignores NUL
  characters at the end of a password. A new password with a NUL is
  `weak-password`. Records made under such a password still open.
- A BIP-39 passphrase with a lone UTF-16 surrogate was accepted; different
  passphrases then gave one account. It is refused at import.
- Text that is not a seed was accepted by `createLocalWalletSecret` and
  refused only at `save`. It is refused at import. `passphrase: null` is no
  longer read as no passphrase.
- `formatLocalWalletSecret`, `forgetLocalWalletSecret`, `createSeedVault`
  and `createVaultSigner` answered a wrong-typed argument with a raw
  `TypeError`. They fail with a fixed error, the vault and the signer when
  they are made.
- The `PreparedTransaction` type checked only `Fee`, `Sequence` and
  `LastLedgerSequence`. Each transaction type keeps its own fields now.
- File store: a lock that could not be removed at once (another program had
  it open) was left behind and held the next writer up for 15 seconds; the
  removal is retried. A directory that refuses new files failed after 20
  seconds on Windows; it fails after about 5. A failed `remove` or password
  change no longer creates the folders of a mistyped path. Two processes
  that each wrote in a loop kept each other out until one failed after 20
  seconds; a writer that is overtaken now gets the next turn.
- Memory store: `add` reported `exists` before it checked the record, and
  read the address twice, so a record with a getter could replace an
  existing one. It behaves like the other stores.
- IndexedDB store: an open request that never answered left every call
  pending. It fails with `storage-unavailable` after 15 seconds, and a
  connection that cannot be used is closed.
- CLI: an empty `--vault` or `NETWORK_WALLET_CORE` fell back to another
  vault; it is refused. On Windows no prompt could be read while stdin was
  redirected. `generate --overwrite` was accepted and did nothing. A reader
  that closed the output early caused a stack trace; the CLI now stops
  with exit status 141. A look-alike of "yes"
  (`ye` + U+017F) confirmed `sign-tx`.

### Changed

- The vault signer checks a message before it asks for the password.
- An all-zero `EmailHash` and a three-character currency code in its
  160-bit hex form are signed; both were refused as not carried as written.
- CLI: a secret that is not one is reported as such, before any password is
  asked for, and a missing password names the variable to set. A
  transaction or message file that names a key twice is refused.

## [1.0.0] - 2026-12-21

### Changed

- `remove` reports `not-found` from the store itself, in the same atomic
  step as the deletion: of two overlapping calls one succeeds and the other
  gets `not-found`, in every store. Custom stores must do the same.
- `signTransaction`, `inspectTransaction` and the vault signer take a
  `PreparedTransaction` (`Fee`, `Sequence`, `LastLedgerSequence` required,
  `Account` optional) in place of the xrpl.js `Transaction` type.
- The vault signer checks a transaction before it asks for the password.
- A mnemonic is checked against the English word list and its checksum when
  it is imported, and a secret too long to store is refused at that point
  (`invalid-secret`), not when it is saved.
- `createFileStore` resolves a relative path once, when the store is made.
- `createMemoryStore` refuses two initial records for one address
  (`exists`).
- `isSeedVaultBackupText` parses the JSON, so every spelling the backup
  parser accepts is recognised.
- CLI: an option the command does not read, and an option given twice, are
  refused; options are checked before any input is read.

### Added

- Error code `unsupported-version`: the IndexedDB database was upgraded by
  a newer application.
- Plain transaction objects from another JavaScript context (iframe, worker,
  `vm`) are accepted.
- CLI `sign-tx` names the flags of `LoanSet` and of the transactions inside
  a `Batch`, and lists any bit it cannot name.
- CLI `import --type mnemonic` says that only the English word list is
  supported when a phrase is refused.
- A type check of the built package as a Node project without the DOM
  library sees it (`npm run typecheck:consumer`).

### Fixed

- The package's types no longer need TypeScript's DOM library in a Node
  project.
- The package loads on Node 22 (`ECDSA` is taken from the xrpl.js default
  export).

## [0.1.0] - 2026-12-15

First public release.

### Added

- Key generation (Ed25519, secp256k1) and import of family seeds, BIP-39
  mnemonics with passphrase, raw hex private keys and Xaman Secret Numbers.
- Encrypted containers (PBKDF2-SHA-256 600,000 iterations, AES-256-GCM,
  address as additional data), byte-compatible with the XRPL Lending Network
  web app.
- Vault API: save, unlock for one operation, reveal, change password,
  encrypted backup export and import, remove.
- Stores: IndexedDB (browser), JSON file with cross-process locking (Node),
  memory.
- Offline signing of prepared transactions (required `Fee`, `Sequence`,
  `LastLedgerSequence`; fee cap; refusal of fields the XRPL encoding would
  drop or reinterpret), `inspectTransaction` for review, and signing and
  verification of UTF-8 messages.
- CLI `network-wallet-core`.
- Threat model in `docs/threat-model.md`.
