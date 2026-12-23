import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { HARDENED_OFFSET, HDKey } from "@scure/bip32";
import * as bip39 from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { deriveKeypair, generateSeed } from "ripple-keypairs";
import xrpl, { decodeSeed, encodeSeed, Wallet } from "xrpl";

import { SEED_VAULT_MAX_CIPHERTEXT_BYTES } from "./constants.js";
import { SeedVaultError } from "./errors.js";

/**
 * What is encrypted: the secret as the user gave it, so "reveal" shows
 * the same thing back. Xaman Secret Numbers are stored as the family seed
 * they encode (the same key).
 */
export type LocalWalletSecret =
  | { kind: "seed"; seed: string }
  | { kind: "mnemonic"; passphrase: string; words: string[] }
  | { kind: "hex"; privateKey: string };

export type LocalWalletImportInput =
  | {
      type: "seed";
      value: string;
      /**
       * Key algorithm to use with the seed. By default it is read from the
       * seed's own encoding ("sEd..." is Ed25519, any other "s..." is
       * secp256k1, as rippled does). Set "ed25519" for an "s..." seed that
       * was used with Ed25519 (for example xrpl.js `Wallet.fromSeed`, whose
       * default is Ed25519 whatever the encoding).
       */
      algorithm?: "ed25519" | "secp256k1";
    }
  | { type: "mnemonic"; passphrase?: string; value: ReadonlyArray<string> }
  | { type: "xaman"; value: ReadonlyArray<string> }
  | { type: "hex"; value: string };

const SECRET_PAYLOAD_VERSION = 1;
/** XRPL_MNEMONIC_DERIVATION_PATH, m/44'/144'/0'/0/0, as child indexes. */
const XRPL_MNEMONIC_DERIVATION_INDEXES = [44 + HARDENED_OFFSET, 144 + HARDENED_OFFSET, HARDENED_OFFSET, 0, 0] as const;
const HEX_PRIVATE_KEY = /^(ED|00)?[0-9A-F]{64}$/u;
const MNEMONIC_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === "string");

const toHex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();

const fromHex = (hex: string) => {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
};

/**
 * Xaman Secret Numbers (XLS-12): 8 groups of a 5-digit value (2 bytes of
 * entropy) plus a position-dependent checksum digit.
 */
const secretNumbersToEntropy = (groups: ReadonlyArray<string>): Uint8Array => {
  if (!Array.isArray(groups) || groups.length !== 8) throw new SeedVaultError("invalid-secret");
  const entropy = new Uint8Array(16);
  // By index, not forEach: an array with holes must not skip the checks for the missing rows.
  for (let index = 0; index < 8; index += 1) {
    const raw: unknown = groups[index];
    if (typeof raw !== "string") {
      entropy.fill(0);
      throw new SeedVaultError("invalid-secret");
    }
    const group = raw.trim();
    const value = Number(group.slice(0, 5));
    if (!/^\d{6}$/u.test(group) || value > 0xffff || (value * (index * 2 + 1)) % 9 !== Number(group.slice(5))) {
      entropy.fill(0);
      throw new SeedVaultError("invalid-secret");
    }
    entropy[index * 2] = value >> 8;
    entropy[index * 2 + 1] = value & 0xff;
  }
  return entropy;
};

/** NFKD as BIP-39 prescribes, so what is stored and revealed is the wordlist spelling. */
const normalizeWords = (words: ReadonlyArray<string>) => {
  if (!Array.isArray(words) || !words.every((word) => typeof word === "string")) throw new SeedVaultError("invalid-secret");
  return words.flatMap((word) => word.normalize("NFKD").trim().toLowerCase().split(/\s+/u)).filter(Boolean);
};

/**
 * JSON bytes of the secret, the AES-GCM plaintext; the caller wipes them.
 * Only the known fields are written, in the Lending Network web app's key order, so
 * extra properties of the object never end up encrypted.
 */
export const encodeLocalWalletSecret = (secret: LocalWalletSecret): Uint8Array => {
  let payload: Record<string, unknown>;
  if (!isRecord(secret)) throw new SeedVaultError("invalid-secret");
  switch (secret.kind) {
    case "seed":
      if (typeof secret.seed !== "string") throw new SeedVaultError("invalid-secret");
      payload = { v: SECRET_PAYLOAD_VERSION, kind: "seed", seed: secret.seed };
      break;
    case "mnemonic":
      if (
        typeof secret.passphrase !== "string" ||
        !Array.isArray(secret.words) ||
        !secret.words.every((word) => typeof word === "string")
      ) {
        throw new SeedVaultError("invalid-secret");
      }
      payload = { v: SECRET_PAYLOAD_VERSION, kind: "mnemonic", passphrase: secret.passphrase, words: secret.words };
      break;
    case "hex":
      if (typeof secret.privateKey !== "string") throw new SeedVaultError("invalid-secret");
      payload = { v: SECRET_PAYLOAD_VERSION, kind: "hex", privateKey: secret.privateKey };
      break;
    default:
      throw new SeedVaultError("invalid-secret");
  }
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  // A container holds at most this much; in practice only a very long BIP-39 passphrase gets here.
  if (bytes.length > SEED_VAULT_MAX_CIPHERTEXT_BYTES) {
    bytes.fill(0);
    throw new SeedVaultError("invalid-secret");
  }
  return bytes;
};

export const decodeLocalWalletSecret = (bytes: Uint8Array): LocalWalletSecret => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new SeedVaultError("invalid-secret");
  }
  if (!isRecord(parsed) || parsed.v !== SECRET_PAYLOAD_VERSION) throw new SeedVaultError("invalid-secret");
  if (parsed.kind === "seed" && typeof parsed.seed === "string" && parsed.seed) {
    return { kind: "seed", seed: parsed.seed };
  }
  if (
    parsed.kind === "mnemonic" &&
    Array.isArray(parsed.words) &&
    parsed.words.every((word): word is string => typeof word === "string") &&
    typeof parsed.passphrase === "string"
  ) {
    return { kind: "mnemonic", passphrase: parsed.passphrase, words: parsed.words };
  }
  if (parsed.kind === "hex" && typeof parsed.privateKey === "string" && HEX_PRIVATE_KEY.test(parsed.privateKey)) {
    return { kind: "hex", privateKey: parsed.privateKey };
  }
  throw new SeedVaultError("invalid-secret");
};

const walletFromHexKey = async (privateKey: string): Promise<Wallet> => {
  // Normalised input only (createLocalWalletSecret uppercases): a lowercase
  // "ed" prefix would otherwise be read as a secp256k1 key.
  if (!HEX_PRIVATE_KEY.test(privateKey)) throw new SeedVaultError("invalid-secret");
  // A prefix exists only on 66-character keys; a bare 64-character key is
  // secp256k1 even when its first byte happens to be 0xED.
  if (privateKey.length === 66 && privateKey.startsWith("ED")) {
    const key = fromHex(privateKey.slice(2));
    try {
      return new Wallet(`ED${toHex(ed25519.getPublicKey(key))}`, privateKey);
    } finally {
      key.fill(0);
    }
  }
  const raw = privateKey.length === 66 ? privateKey.slice(2) : privateKey;
  const key = fromHex(raw);
  try {
    return new Wallet(toHex(secp256k1.getPublicKey(key, true)), `00${raw}`);
  } finally {
    key.fill(0);
  }
};

const walletFromMnemonic = async (words: ReadonlyArray<string>, passphrase: string): Promise<Wallet> => {
  const mnemonic = words.join(" ");
  if (!bip39.validateMnemonic(mnemonic, wordlist)) throw new SeedVaultError("invalid-secret");
  const seed = bip39.mnemonicToSeedSync(mnemonic, passphrase);
  // Derived one level at a time so every intermediate node's private data
  // is wiped, not only the leaf's (HDKey.derive leaves its parents behind).
  const nodes: HDKey[] = [];
  try {
    let node = HDKey.fromMasterSeed(seed);
    nodes.push(node);
    for (const index of XRPL_MNEMONIC_DERIVATION_INDEXES) {
      node = node.deriveChild(index);
      nodes.push(node);
    }
    if (!node.privateKey || !node.publicKey) throw new SeedVaultError("invalid-secret");
    return new Wallet(toHex(node.publicKey), `00${toHex(node.privateKey)}`);
  } finally {
    for (const node of nodes) {
      node.wipePrivateData();
      node.chainCode?.fill(0);
    }
    seed.fill(0);
  }
};

/** The signing wallet of a decrypted secret. Throws "invalid-secret" for a malformed one. */
export const deriveLocalWallet = async (secret: LocalWalletSecret): Promise<Wallet> => {
  try {
    switch (secret.kind) {
      case "seed": {
        // Not Wallet.fromSeed: xrpl.js 4 defaults it to ed25519 even for a
        // secp256k1 ("s...", not "sEd...") seed and derives another address.
        // ripple-keypairs reads the algorithm from the seed itself.
        const { privateKey, publicKey } = deriveKeypair(secret.seed);
        return new Wallet(publicKey, privateKey, { seed: secret.seed });
      }
      case "mnemonic":
        return await walletFromMnemonic(secret.words, secret.passphrase);
      case "hex":
        return await walletFromHexKey(secret.privateKey);
      default:
        throw new SeedVaultError("invalid-secret");
    }
  } catch {
    throw new SeedVaultError("invalid-secret");
  }
};

export interface GenerateOptions {
  /** Key algorithm of the new family seed; Ed25519 by default. */
  algorithm?: "ed25519" | "secp256k1";
}

/** Generates an XRPL family seed from 128 bits of Web Crypto randomness. */
export const generateLocalWalletSecret = async (options: GenerateOptions = {}): Promise<LocalWalletSecret> => {
  const crypto = globalThis.crypto;
  if (typeof crypto?.getRandomValues !== "function") {
    throw new SeedVaultError("storage-unavailable");
  }

  const algorithm = options?.algorithm ?? "ed25519";
  // An unknown name must not silently fall back to the default.
  if (algorithm !== "ed25519" && algorithm !== "secp256k1") throw new SeedVaultError("invalid-secret");
  const entropy = new Uint8Array(16);
  try {
    crypto.getRandomValues(entropy);
    const { seed } = Wallet.fromEntropy(entropy, {
      algorithm: algorithm === "secp256k1" ? xrpl.ECDSA.secp256k1 : xrpl.ECDSA.ed25519,
    });
    if (!seed) throw new SeedVaultError("storage-unavailable");
    return { kind: "seed", seed };
  } finally {
    entropy.fill(0);
  }
};

/**
 * User input as a storable secret, normalised: lowercase mnemonic words,
 * uppercase hex without 0x, Secret Numbers as the family seed they encode.
 */
export const createLocalWalletSecret = async (input: LocalWalletImportInput): Promise<LocalWalletSecret> => {
  if (!isRecord(input)) throw new SeedVaultError("invalid-secret");
  switch (input.type) {
    case "seed": {
      if (typeof input.value !== "string") throw new SeedVaultError("invalid-secret");
      const seed = input.value.trim();
      if (!seed) throw new SeedVaultError("invalid-secret");
      if (input.algorithm !== undefined && input.algorithm !== "ed25519" && input.algorithm !== "secp256k1") {
        throw new SeedVaultError("invalid-secret");
      }
      let bytes: Uint8Array | undefined;
      try {
        // Decoded here in every case, so text that is not a seed is refused now and not at save.
        const decoded = decodeSeed(seed);
        bytes = decoded.bytes;
        if (input.algorithm === undefined || decoded.type === input.algorithm) return { kind: "seed", seed };
        // The same 16 bytes under the requested algorithm: stored in the
        // encoding that names it, so every later derivation agrees.
        return { kind: "seed", seed: encodeSeed(bytes, input.algorithm) };
      } catch {
        throw new SeedVaultError("invalid-secret");
      } finally {
        bytes?.fill(0);
      }
    }
    case "mnemonic": {
      const words = normalizeWords(input.value);
      if (!MNEMONIC_WORD_COUNTS.has(words.length)) throw new SeedVaultError("invalid-secret");
      const passphrase = input.passphrase === undefined ? "" : input.passphrase;
      // A lone surrogate would be hashed as U+FFFD: different passphrases would then give one account.
      if (typeof passphrase !== "string" || LONE_SURROGATE.test(passphrase)) throw new SeedVaultError("invalid-secret");
      // English word list and checksum, checked here so that a bad phrase fails before a password is asked for.
      if (!bip39.validateMnemonic(words.join(" "), wordlist)) throw new SeedVaultError("invalid-secret");
      const secret: LocalWalletSecret = { kind: "mnemonic", passphrase, words };
      // Too long to store (see encodeLocalWalletSecret): refused now, not at save.
      encodeLocalWalletSecret(secret).fill(0);
      return secret;
    }
    case "hex": {
      if (typeof input.value !== "string") throw new SeedVaultError("invalid-secret");
      const privateKey = input.value.trim().replace(/^0x/iu, "").toUpperCase();
      if (!HEX_PRIVATE_KEY.test(privateKey)) throw new SeedVaultError("invalid-secret");
      return { kind: "hex", privateKey };
    }
    case "xaman": {
      const entropy = secretNumbersToEntropy(input.value);
      try {
        return { kind: "seed", seed: generateSeed({ algorithm: "ecdsa-secp256k1", entropy }) };
      } finally {
        entropy.fill(0);
      }
    }
    default:
      throw new SeedVaultError("invalid-secret");
  }
};

/**
 * What "reveal" shows for a secret. A mnemonic passphrase is shown as a
 * JSON string, so leading or trailing spaces and line breaks in it are
 * visible and cannot be mistaken for part of the layout.
 */
export const formatLocalWalletSecret = (secret: LocalWalletSecret): string => {
  if (!isRecord(secret)) throw new SeedVaultError("invalid-secret");
  switch (secret.kind) {
    case "seed":
      if (typeof secret.seed !== "string") throw new SeedVaultError("invalid-secret");
      return secret.seed;
    case "mnemonic":
      if (!isStringArray(secret.words) || typeof secret.passphrase !== "string") throw new SeedVaultError("invalid-secret");
      // Without its passphrase a mnemonic restores another address.
      return secret.passphrase
        ? `${secret.words.join(" ")}\npassphrase: ${JSON.stringify(secret.passphrase)}`
        : secret.words.join(" ");
    case "hex":
      if (typeof secret.privateKey !== "string") throw new SeedVaultError("invalid-secret");
      return secret.privateKey;
    default:
      throw new SeedVaultError("invalid-secret");
  }
};

/**
 * Drops the secret's references. JavaScript strings are immutable, so this
 * does not erase the memory they occupied. It only lets them be collected.
 */
export const forgetLocalWalletSecret = (secret: LocalWalletSecret | null | undefined): void => {
  if (!isRecord(secret)) return;
  switch (secret.kind) {
    case "seed":
      secret.seed = "";
      break;
    case "mnemonic":
      // Whatever shape the object has, forgetting never throws: it runs in finally blocks.
      if (Array.isArray(secret.words)) {
        secret.words.fill("");
        secret.words.length = 0;
      }
      secret.passphrase = "";
      break;
    case "hex":
      secret.privateKey = "";
      break;
  }
};
