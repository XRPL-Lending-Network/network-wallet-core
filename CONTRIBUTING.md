# Contributing

This library handles private keys, so every change is reviewed for security
first.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Pull requests

1. Open an issue first for anything larger than a small fix.
2. Keep the container, backup and secret formats byte-compatible; a format
   change needs a new version number and a migration path.
3. A change to a security check comes with a test that fails when the check
   is removed.
4. Run before pushing:

   ```sh
   npm ci
   npm run typecheck
   npm test
   npm run build
   ```

5. Write code, comments, commit messages and documentation in English.
6. Add a line to the topmost section of `CHANGELOG.md`.

## Dependencies

Direct runtime dependencies are pinned to exact versions; their own
dependencies resolve through the lockfile. Propose upgrades in their
own pull request with the upstream changelog linked.
