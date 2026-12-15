# Security policy

This package handles private keys. Please report vulnerabilities privately
and do not open a public issue for them.

- Use GitHub private vulnerability reporting on this repository (open the
  Security tab and choose "Report a vulnerability"), or
- email dev@xrpl-lending.network.

Include the affected version, a description, and steps to reproduce. We aim to
acknowledge reports within three working days.

## Scope

In scope: key generation, the encrypted container and backup formats, the
stores, signing, and the CLI's handling of passwords and secrets.

Out of scope: the security of the device the vault runs on, weak passwords,
and transaction contents prepared by the caller.
