# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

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
