import {
  SEED_VAULT_AAD_PREFIX,
  SEED_VAULT_CIPHER,
  SEED_VAULT_CONTAINER_VERSION,
  SEED_VAULT_IV_BYTES,
  SEED_VAULT_KDF,
  SEED_VAULT_KEY_BITS,
  SEED_VAULT_MAX_CIPHERTEXT_BYTES,
  SEED_VAULT_PBKDF2_ITERATIONS,
  SEED_VAULT_PBKDF2_MAX_ITERATIONS,
  SEED_VAULT_SALT_BYTES,
  SEED_VAULT_TAG_BYTES,
  isClassicAddress,
} from "./constants.js";
import { base64ToBytes, bytesToBase64 } from "./base64.js";
import { SeedVaultError } from "./errors.js";

/** The only thing that is persisted. It holds no password, key or plaintext. */
export interface SeedVaultContainer {
  version: typeof SEED_VAULT_CONTAINER_VERSION;
  kdf: typeof SEED_VAULT_KDF;
  iterations: number;
  /** base64, 16 bytes, fresh per encryption. */
  salt: string;
  cipher: typeof SEED_VAULT_CIPHER;
  /** base64, 12 bytes, fresh per encryption. */
  iv: string;
  /** base64 AES-GCM output (ciphertext followed by the 16-byte tag). */
  ciphertext: string;
}

interface DecodedContainer {
  ciphertext: Uint8Array;
  iterations: number;
  iv: Uint8Array;
  salt: Uint8Array;
}

const base64Length = (bytes: number) => Math.ceil(bytes / 3) * 4;
const SALT_TEXT_LENGTH = base64Length(SEED_VAULT_SALT_BYTES);
const IV_TEXT_LENGTH = base64Length(SEED_VAULT_IV_BYTES);
const MAX_CIPHERTEXT_TEXT_LENGTH = base64Length(SEED_VAULT_MAX_CIPHERTEXT_BYTES + SEED_VAULT_TAG_BYTES);

const CONTAINER_KEYS = ["cipher", "ciphertext", "iterations", "iv", "kdf", "salt", "version"] as const;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const getSubtle = (): SubtleCrypto => {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new SeedVaultError("storage-unavailable");
  }
  return subtle;
};

/**
 * Validates format, sizes and parameters before anything is decrypted.
 * Unknown keys are refused too, so a container can't smuggle extra data.
 */
export const parseSeedVaultContainer = (value: unknown): SeedVaultContainer => {
  if (!isRecord(value)) throw new SeedVaultError("invalid-container");
  const keys = Object.keys(value).sort();
  if (keys.length !== CONTAINER_KEYS.length || keys.some((key, index) => key !== CONTAINER_KEYS[index])) {
    throw new SeedVaultError("invalid-container");
  }
  const { cipher, ciphertext, iterations, iv, kdf, salt, version } = value;
  if (
    version !== SEED_VAULT_CONTAINER_VERSION ||
    kdf !== SEED_VAULT_KDF ||
    cipher !== SEED_VAULT_CIPHER ||
    typeof iterations !== "number" ||
    !Number.isSafeInteger(iterations) ||
    iterations < SEED_VAULT_PBKDF2_ITERATIONS ||
    iterations > SEED_VAULT_PBKDF2_MAX_ITERATIONS ||
    typeof salt !== "string" ||
    typeof iv !== "string" ||
    typeof ciphertext !== "string"
  ) {
    throw new SeedVaultError("invalid-container");
  }
  // Lengths first, so an oversized string never reaches the base64 decoder.
  if (salt.length !== SALT_TEXT_LENGTH || iv.length !== IV_TEXT_LENGTH || ciphertext.length > MAX_CIPHERTEXT_TEXT_LENGTH) {
    throw new SeedVaultError("invalid-container");
  }
  decodeContainer({ cipher, ciphertext, iterations, iv, kdf, salt, version });
  return { cipher, ciphertext, iterations, iv, kdf, salt, version };
};

const decodeContainer = (container: SeedVaultContainer): DecodedContainer => {
  const salt = base64ToBytes(container.salt);
  const iv = base64ToBytes(container.iv);
  const ciphertext = base64ToBytes(container.ciphertext);
  if (
    salt?.length !== SEED_VAULT_SALT_BYTES ||
    iv?.length !== SEED_VAULT_IV_BYTES ||
    !ciphertext ||
    ciphertext.length <= SEED_VAULT_TAG_BYTES ||
    ciphertext.length > SEED_VAULT_MAX_CIPHERTEXT_BYTES + SEED_VAULT_TAG_BYTES
  ) {
    throw new SeedVaultError("invalid-container");
  }
  return { ciphertext, iterations: container.iterations, iv, salt };
};

const additionalData = (address: string) => {
  // Called from plain JavaScript too: anything but a classic address would
  // be coerced to text ("undefined") and bound as if it were one.
  if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
  return new TextEncoder().encode(`${SEED_VAULT_AAD_PREFIX}${address}`);
};

/**
 * Derives the AES-256-GCM key with PBKDF2-SHA-256. The key is
 * non-extractable, so JavaScript can never read its raw bytes. The
 * password's UTF-8 bytes are used as typed, without trimming or
 * normalisation.
 */
const deriveAesKey = async (password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> => {
  const subtle = getSubtle();
  const passwordBytes = new TextEncoder().encode(password);
  try {
    const material = await subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveKey"]);
    return await subtle.deriveKey(
      { hash: "SHA-256", iterations, name: "PBKDF2", salt: salt as BufferSource },
      material,
      { length: SEED_VAULT_KEY_BITS, name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"],
    );
  } catch {
    throw new SeedVaultError("storage-unavailable");
  } finally {
    passwordBytes.fill(0);
  }
};

export interface EncryptOptions {
  /** At least SEED_VAULT_PBKDF2_ITERATIONS, which is the default. */
  iterations?: number;
}

const AMBIGUOUS_PASSWORD = /\u0000|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/**
 * Encrypts `plaintext` for `address` under `password`. A new random salt
 * (and so a new key) and a new random IV every call, so an IV is never
 * reused with a key. The caller still owns `plaintext` and wipes it.
 */
export const encryptSeedVaultContainer = async (
  address: string,
  plaintext: Uint8Array,
  password: string,
  options: EncryptOptions = {},
): Promise<SeedVaultContainer> => {
  const iterations = options?.iterations ?? SEED_VAULT_PBKDF2_ITERATIONS;
  if (
    !Number.isSafeInteger(iterations) ||
    iterations < SEED_VAULT_PBKDF2_ITERATIONS ||
    iterations > SEED_VAULT_PBKDF2_MAX_ITERATIONS ||
    !(plaintext instanceof Uint8Array) ||
    plaintext.length === 0 ||
    plaintext.length > SEED_VAULT_MAX_CIPHERTEXT_BYTES
  ) {
    throw new SeedVaultError("invalid-container");
  }
  // Never encrypt under a value coerced to text ("undefined", "[object Object]") or under nothing.
  if (typeof password !== "string" || password.length === 0) throw new SeedVaultError("weak-password");
  // Nor under text that other text would open: a lone surrogate is encoded
  // as U+FFFD, and HMAC ignores NUL characters at the end of a short key.
  if (AMBIGUOUS_PASSWORD.test(password)) throw new SeedVaultError("weak-password");
  const aad = additionalData(address);
  const subtle = getSubtle();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(SEED_VAULT_SALT_BYTES));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(SEED_VAULT_IV_BYTES));
  const key = await deriveAesKey(password, salt, iterations);
  let ciphertext: ArrayBuffer;
  try {
    ciphertext = await subtle.encrypt(
      { additionalData: aad as BufferSource, iv: iv as BufferSource, name: "AES-GCM", tagLength: SEED_VAULT_TAG_BYTES * 8 },
      key,
      plaintext as BufferSource,
    );
  } catch {
    throw new SeedVaultError("storage-unavailable");
  }
  return {
    cipher: SEED_VAULT_CIPHER,
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    iterations,
    iv: bytesToBase64(iv),
    kdf: SEED_VAULT_KDF,
    salt: bytesToBase64(salt),
    version: SEED_VAULT_CONTAINER_VERSION,
  };
};

/**
 * Validates, then decrypts. A wrong password and an altered container fail
 * the same way ("decrypt-failed"): AES-GCM can't tell them apart, and the
 * error says nothing about the data. The caller wipes the returned bytes.
 */
export const decryptSeedVaultContainer = async (
  address: string,
  container: unknown,
  password: string,
): Promise<Uint8Array> => {
  const decoded = decodeContainer(parseSeedVaultContainer(container));
  if (typeof password !== "string") throw new SeedVaultError("decrypt-failed");
  const aad = additionalData(address);
  const subtle = getSubtle();
  const key = await deriveAesKey(password, decoded.salt, decoded.iterations);
  try {
    const plaintext = await subtle.decrypt(
      { additionalData: aad as BufferSource, iv: decoded.iv as BufferSource, name: "AES-GCM", tagLength: SEED_VAULT_TAG_BYTES * 8 },
      key,
      decoded.ciphertext as BufferSource,
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new SeedVaultError("decrypt-failed");
  }
};

export const isSameSeedVaultContainer = (left: SeedVaultContainer, right: SeedVaultContainer): boolean =>
  isRecord(left) && isRecord(right) && CONTAINER_KEYS.every((key) => left[key] === right[key]);
