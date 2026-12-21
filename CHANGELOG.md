# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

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
