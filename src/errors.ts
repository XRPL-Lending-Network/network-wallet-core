/**
 * Every failure of the vault and the stores is one of these codes. The
 * message is a fixed code-level text: it never carries the password, the
 * secret, key material, ciphertext or an underlying exception's text, so it
 * is safe to log. Applications map the code to their own wording.
 */
export type SeedVaultErrorCode =
  /** Wrong password, or the ciphertext/IV/salt was altered (AES-GCM tag check). */
  | "decrypt-failed"
  /** The stored container or backup is not in a format/parameter range we accept. */
  | "invalid-container"
  /** The decrypted secret is malformed or derives another address than its record. */
  | "invalid-secret"
  /** A record for this address exists already; overwriting needs an explicit choice. */
  | "exists"
  /** No record for this address in the store. */
  | "not-found"
  /** The stored data changed during the update (another writer); nothing was written. */
  | "conflict"
  /** Web Crypto or the store (IndexedDB, the vault file) is unavailable, or a write failed. */
  | "storage-unavailable"
  /** The browser database was upgraded by a newer version of the application; this one cannot open it. */
  | "unsupported-version"
  /** A new password is too short, empty, not a string or not well-formed text. */
  | "weak-password";

const MESSAGES: Record<SeedVaultErrorCode, string> = {
  conflict: "The wallet record changed during the update.",
  "decrypt-failed": "Wrong password or damaged wallet data.",
  exists: "A wallet for this address is already stored.",
  "invalid-container": "The wallet data has an unsupported format.",
  "invalid-secret": "The wallet data is damaged.",
  "not-found": "This wallet is not stored here.",
  "storage-unavailable": "Secure wallet storage is unavailable.",
  "unsupported-version": "The wallet storage was upgraded by a newer version; update this application.",
  "weak-password": "The password is too short.",
};

export class SeedVaultError extends Error {
  readonly code: SeedVaultErrorCode;

  constructor(code: SeedVaultErrorCode) {
    // No `cause`: the underlying error could quote the data it choked on.
    super(MESSAGES[code]);
    this.name = "SeedVaultError";
    this.code = code;
  }
}

export const isSeedVaultError = (error: unknown, code?: SeedVaultErrorCode): error is SeedVaultError =>
  error instanceof SeedVaultError && (code === undefined || error.code === code);
