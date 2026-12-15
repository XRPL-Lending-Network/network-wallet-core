/**
 * Seed vault: the XRPL secret of an account is encrypted on the device
 * (PBKDF2-SHA-256, then AES-256-GCM, both from Web Crypto) and only the encrypted
 * container is stored. The secret, the password and the AES key are never
 * persisted and never sent anywhere.
 */
export const SEED_VAULT_CONTAINER_VERSION = 1;
export const SEED_VAULT_KDF = "PBKDF2-SHA-256";
export const SEED_VAULT_CIPHER = "AES-256-GCM";

/**
 * OWASP 2023 baseline for PBKDF2-HMAC-SHA-256. A container with fewer
 * iterations is refused; more are accepted up to the maximum, so the
 * baseline can be raised later without breaking existing records.
 */
export const SEED_VAULT_PBKDF2_ITERATIONS = 600_000;
export const SEED_VAULT_PBKDF2_MAX_ITERATIONS = 10_000_000;

export const SEED_VAULT_SALT_BYTES = 16;
export const SEED_VAULT_IV_BYTES = 12;
export const SEED_VAULT_KEY_BITS = 256;
/** AES-GCM authentication tag appended by Web Crypto. */
export const SEED_VAULT_TAG_BYTES = 16;
/** A seed, hex key or mnemonic payload is a few hundred bytes (a long BIP-39 passphrase adds its own length); anything larger is not ours. */
export const SEED_VAULT_MAX_CIPHERTEXT_BYTES = 4_096;

/**
 * Recommended minimum password length. The stored container can be
 * attacked offline, so a short password protects it less than a long one.
 */
export const SEED_VAULT_PASSWORD_MINIMUM_LENGTH = 8;

/** Shape of a classic XRPL address (base58, no checksum check): what a record may be keyed by. */
export const XRPL_CLASSIC_ADDRESS = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/u;

/** A string that is a classic address by shape; anything else (also a non-string) is not. */
export const isClassicAddress = (value: unknown): value is string => typeof value === "string" && XRPL_CLASSIC_ADDRESS.test(value);

/** Binds a container to its address: prefix of the AES-GCM additional data, the classic address follows. */
export const SEED_VAULT_AAD_PREFIX = "xrpl-seed-vault:v1:";

export const SEED_VAULT_DB_NAME = "xrpl-seed-vault";
export const SEED_VAULT_DB_VERSION = 1;
export const SEED_VAULT_STORE_NAME = "wallets";

export const SEED_VAULT_BACKUP_FORMAT = "xrpl-seed-vault-backup";
export const SEED_VAULT_BACKUP_VERSION = 1;
export const SEED_VAULT_BACKUP_MAX_BYTES = 16_384;

export const SEED_VAULT_FILE_FORMAT = "xrpl-seed-vault-file";
export const SEED_VAULT_FILE_VERSION = 1;

/** Same derivation path as xrpl.js Wallet.fromMnemonic. */
export const XRPL_MNEMONIC_DERIVATION_PATH = "m/44'/144'/0'/0/0";
