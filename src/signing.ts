import { deriveAddress, sign, verify } from "ripple-keypairs";
import { decode, encode, isValidXAddress, validate, xAddressToClassicAddress, type Transaction, type Wallet } from "xrpl";

import { XRPL_CLASSIC_ADDRESS } from "./constants.js";
import type { SeedVault } from "./vault.js";

const utf8ToHex = (text: string): string =>
  Array.from(new TextEncoder().encode(text), (byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The fields a transaction type declares. xrpl.js transaction types also
 * allow any other string key; with that left in, `Omit` would keep nothing
 * else and every object would pass.
 */
type KnownFields<T> = { [K in keyof T as string extends K ? never : number extends K ? never : K]: T[K] };

/**
 * A transaction ready to sign: any xrpl.js transaction with `Fee`,
 * `Sequence` and `LastLedgerSequence` filled in. `Account` may be left
 * out; the signer's address is used.
 */
export type PreparedTransaction = Transaction extends infer T
  ? T extends Transaction
    ? Omit<KnownFields<T>, "Account" | "Fee" | "LastLedgerSequence" | "Sequence"> & {
        Account?: string;
        Fee: string;
        LastLedgerSequence: number;
        Sequence: number;
      }
    : never
  : never;

export interface SignedTransaction {
  hash: string;
  tx_blob: string;
}

export interface SignedMessage {
  message: string;
  publicKey: string;
  signature: string;
  signerAddress: string;
}

/**
 * Fields the signer refuses to fill: signing is offline, so the caller
 * prepares the transaction (for example with xrpl.js `client.autofill`).
 * LastLedgerSequence is required so a signed blob cannot be held back and
 * submitted at any later time.
 */
const REQUIRED_FIELDS = ["Fee", "Sequence", "LastLedgerSequence"] as const;

const UINT32_MAX = 0xffff_ffff;
const TF_INNER_BATCH_TXN = 0x4000_0000;
const DROPS = /^\d{1,19}$/u;

/**
 * 1 XRP. A typical fee is 10-20 drops. Transactions that burn an owner
 * reserve as their fee (AccountDelete, AMMCreate) need a higher limit.
 */
export const DEFAULT_MAX_FEE_DROPS = 1_000_000n;

export interface SignTransactionOptions {
  /** Refuse a Fee above this many drops (default DEFAULT_MAX_FEE_DROPS). */
  maxFeeDrops?: bigint | number | string;
  /** Refuse to inspect or sign if xrpl.js warnings cannot be suppressed. */
  requireSilentWarnings?: boolean;
}

const NOT_PLAIN = "The transaction is not plain JSON data.";
const NOT_AS_GIVEN =
  "The transaction has a field or a value that the XRPL encoding would not carry as written; nothing was signed.";
const NOT_ENCODABLE = "The transaction is not valid for the XRPL encoding; nothing was signed.";
const NOT_VALID = "The transaction is not a valid XRPL transaction of its type; nothing was signed.";
const MAX_DEPTH = 32;

/**
 * `toPlain` makes a deep copy of plain data only. Everything after it works
 * on the copy, so an object or an array with getters, a proxy or inherited
 * keys cannot show one value to the checks and another to the signer. Each
 * property is read once.
 */
const OBJECT_PROTOTYPE_KEYS: ReadonlySet<string> = new Set(Object.getOwnPropertyNames(Object.prototype));

/**
 * No prototype, this realm's Object.prototype, or another realm's (an
 * object made in an iframe, a worker or a VM context): the root of a
 * prototype chain that carries no fields of its own.
 */
const isPlainPrototype = (prototype: unknown): boolean => {
  if (prototype === null || prototype === Object.prototype) return true;
  if (typeof prototype !== "object" || Object.getPrototypeOf(prototype) !== null) return false;
  // Nothing on it that Object.prototype does not have: a parent object carrying fields is not a root.
  return Reflect.ownKeys(prototype).every((key) => typeof key === "string" && OBJECT_PROTOTYPE_KEYS.has(key));
};

/**
 * Array.prototype of this realm or of another: itself an array, directly
 * above a plain root. An instance of a class that extends Array has the
 * class's prototype here, which is not an array.
 */
const isPlainArrayPrototype = (prototype: unknown): boolean =>
  prototype === Array.prototype || (Array.isArray(prototype) && isPlainPrototype(Object.getPrototypeOf(prototype)));

const toPlain = (value: unknown, depth = 0): unknown => {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(NOT_PLAIN);
    return value;
  }
  if (typeof value !== "object" || depth > MAX_DEPTH) throw new Error(NOT_PLAIN);
  if (Array.isArray(value)) {
    if (!isPlainArrayPrototype(Object.getPrototypeOf(value))) throw new Error(NOT_PLAIN);
    const length = value.length;
    // Indexes and "length" only: no holes and no other properties.
    if (Reflect.ownKeys(value).length !== length + 1) throw new Error(NOT_PLAIN);
    const items: unknown[] = [];
    // Read by index, one property at a time, never through the array's iterator.
    for (let index = 0; index < length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) throw new Error(NOT_PLAIN);
      items.push(toPlain(descriptor.value, depth + 1));
    }
    return items;
  }
  if (!isPlainPrototype(Object.getPrototypeOf(value))) throw new Error(NOT_PLAIN);
  const copy: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== "string" || !descriptor || !descriptor.enumerable || !("value" in descriptor)) throw new Error(NOT_PLAIN);
    if (descriptor.value === undefined) continue;
    // defineProperty: "__proto__" stays an ordinary own key of the copy.
    Object.defineProperty(copy, key, { configurable: true, enumerable: true, value: toPlain(descriptor.value, depth + 1), writable: true });
  }
  return copy;
};

/**
 * The checks that need no key. Returns a plain deep copy with `Account` set
 * to the classic address, without `SigningPubKey` (the signer sets its own)
 * and without top-level null fields (xrpl.js treats those as absent).
 * Error texts are fixed: they name a field, never a value from the input.
 */
const prepare = (address: string, transaction: unknown, options: SignTransactionOptions | undefined): Record<string, unknown> => {
  if (!isRecord(transaction)) throw new Error("The transaction is not an object.");
  const tx = toPlain(transaction) as Record<string, unknown>;
  for (const key of Object.keys(tx)) if (tx[key] === null) delete tx[key];
  delete tx.SigningPubKey;
  if ("TxnSignature" in tx || "Signers" in tx) throw new Error("The transaction already carries a signature field.");
  const account = tx.Account ?? address;
  if (typeof account !== "string") throw new Error("The transaction is not for this account.");
  if (account !== address) {
    // An X-address is accepted only as another spelling of the same account:
    // one with a tag would add a SourceTag the caller never wrote.
    if (!isValidXAddress(account)) throw new Error("The transaction is not for this account.");
    const decoded = xAddressToClassicAddress(account);
    if (decoded.classicAddress !== address) throw new Error("The transaction is not for this account.");
    if (decoded.tag !== false) throw new Error("The transaction Account is an X-address with a tag; use SourceTag.");
  }
  tx.Account = address;
  for (const field of REQUIRED_FIELDS) {
    if (tx[field] === undefined) throw new Error(`The transaction has no ${field}; prepare it before signing.`);
  }
  for (const field of ["Sequence", "LastLedgerSequence"] as const) {
    const value = tx[field];
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > UINT32_MAX) {
      throw new Error(`The transaction ${field} is not a valid ledger index.`);
    }
  }
  const fee = tx.Fee;
  if (typeof fee !== "string" || !DROPS.test(fee)) throw new Error("The transaction Fee is not a whole number of drops.");
  const limit = options?.maxFeeDrops ?? DEFAULT_MAX_FEE_DROPS;
  if (!["bigint", "number", "string"].includes(typeof limit) || !DROPS.test(String(limit))) {
    throw new Error("maxFeeDrops is not a whole number of drops.");
  }
  if (BigInt(fee) > BigInt(limit)) throw new Error("The transaction Fee exceeds the fee limit (maxFeeDrops).");
  // Set only on the transactions inside a Batch, which the Batch signature covers; never signed on its own.
  if (typeof tx.Flags === "number" && Math.floor(tx.Flags / TF_INNER_BATCH_TXN) % 2 === 1) {
    throw new Error("The transaction has the inner batch flag (tfInnerBatchTxn); it is signed as part of its Batch only.");
  }
  return tx;
};

/** xrpl.js warnings can include input. Strict callers require suppression before calling it. */
const quietly = <T>(requireSilentWarnings: boolean, run: () => T): T => {
  const warn = console.warn;
  const mute = () => undefined;
  let silenced = false;
  try {
    console.warn = mute;
    silenced = console.warn === mute;
  } catch {
    // Some runtimes freeze the console.
  }
  if (requireSilentWarnings && !silenced) throw new Error("Cannot suppress xrpl.js warnings in this runtime.");
  try {
    return run();
  } finally {
    if (silenced) console.warn = warn;
  }
};

const HEX = /^(?:[0-9A-Fa-f]{2})+$/u;
/** A decimal as the encoder itself writes one: no padding, lowercase exponent (hex text is uppercase). */
const CANONICAL_DECIMAL = /^-?(?:0|[1-9]\d*)(?:\.\d*[1-9])?(?:e-?\d+)?$/u;
/** 64-bit integers are written as hex in XRPL JSON and come back padded to 16 digits. */
const UINT64_HEX = /^[0-9A-F]{16}$/u;
const DECIMAL = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/u;
const ZERO_HASH128 = "0".repeat(32);
/** A standard currency code as the decoder writes it (never "XRP", which has no 160-bit spelling of its own). */
const STANDARD_CURRENCY = /^(?!XRP$)[A-Za-z0-9?!@#$%^&*<>(){}[\]|]{3}$/u;

/** A decimal number as [sign, significant digits, power of ten], or null for anything else. */
const decimalParts = (text: string): [string, string, number] | null => {
  const match = DECIMAL.exec(text);
  if (!match) return null;
  const fraction = match[3] ?? "";
  const digits = `${match[2] ?? ""}${fraction}`.replace(/^0+/u, "");
  const trimmed = digits.replace(/0+$/u, "");
  if (trimmed === "") return ["", "0", 0];
  const exponent = Number(match[4] ?? "0") - fraction.length + (digits.length - trimmed.length);
  if (!Number.isSafeInteger(exponent)) return null;
  return [match[1] ?? "", trimmed, exponent];
};

/** Whether the encoded text is the given text, up to spelling that cannot change its meaning. */
const sameText = (given: string, encoded: string): boolean => {
  if (given === encoded) return true;
  // Hex in another letter case; never another length (the codec drops the
  // last digit of odd-length hex and reads short hex as a number).
  if (HEX.test(given) && given.length === encoded.length && given.toUpperCase() === encoded.toUpperCase()) return true;
  // A 64-bit integer given as shorter hex.
  if (UINT64_HEX.test(encoded) && /^[0-9A-Fa-f]{1,16}$/u.test(given) && given.toUpperCase().padStart(16, "0") === encoded) return true;
  // The same number written with trailing zeros or an exponent ("10.0" for
  // "10"). Only against a decimal in the encoder's own spelling (hex that
  // happens to read as a number, like "0E12", is not one), and not with
  // leading zeros ("010" could be meant as something else than ten).
  if (CANONICAL_DECIMAL.test(encoded) && !/^-?0\d/u.test(given)) {
    const left = decimalParts(given);
    const right = decimalParts(encoded);
    if (left && right) return left[0] === right[0] && left[1] === right[1] && left[2] === right[2];
  }
  // A 128-bit hash of zeros (EmailHash, to clear it) is decoded as the empty string; both are the same 16 bytes.
  if (encoded === "" && given === ZERO_HASH128) return true;
  // A three-character currency code given in its 160-bit form.
  if (STANDARD_CURRENCY.test(encoded) && given.toUpperCase() === `${"0".repeat(24)}${utf8ToHex(encoded)}${"0".repeat(10)}`) return true;
  // An X-address without a tag is another spelling of its classic address.
  if (isValidXAddress(given)) {
    const decoded = xAddressToClassicAddress(given);
    return decoded.tag === false && decoded.classicAddress === encoded;
  }
  return false;
};

/**
 * The XRPL binary encoding is lenient: it skips some keys it does not know
 * (any key not starting with an ASCII capital, such as "amount", "__proto__"
 * or a look-alike that begins with an invisible character), and reads many
 * values loosely ("0x10" or " 10" as an amount, "9e8" as the number 9, an
 * empty string as the all-zero account, odd-length hex with its last digit
 * dropped). The signed transaction would then differ from the object the
 * caller looked at. So the encoded transaction is decoded again and
 * compared with what was given: every key must be there, no key may have
 * been added, and every value must be the same (up to hex letter case,
 * equal decimal numbers and an untagged X-address).
 *
 * Two additions by the encoder are expected: `DestinationTag` next to a
 * `Destination` given as a tagged X-address, and the signature fields.
 * Path steps may carry rippled's informational `type` / `type_hex`.
 */
const assertEncodedAsGiven = (given: unknown, encoded: unknown, added: ReadonlySet<string>, inPaths = false): void => {
  if (Array.isArray(given)) {
    if (!Array.isArray(encoded) || encoded.length !== given.length) throw new Error(NOT_AS_GIVEN);
    given.forEach((item, index) => assertEncodedAsGiven(item, encoded[index], NOTHING_ADDED, inPaths));
    return;
  }
  if (isRecord(given)) {
    if (!isRecord(encoded)) throw new Error(NOT_AS_GIVEN);
    const expected = new Set<string>();
    for (const key of Object.keys(given)) {
      if (inPaths && (key === "type" || key === "type_hex")) continue;
      let value = given[key];
      if (key === "Destination" && typeof value === "string" && isValidXAddress(value)) {
        // The one place a tagged X-address is taken apart: the tag must
        // arrive as DestinationTag, and the caller must not also give one.
        const decoded = xAddressToClassicAddress(value);
        if (decoded.tag !== false) {
          if (Object.hasOwn(given, "DestinationTag") || encoded.DestinationTag !== decoded.tag) throw new Error(NOT_AS_GIVEN);
          expected.add("DestinationTag");
          value = decoded.classicAddress;
        }
      }
      if (!Object.hasOwn(encoded, key)) throw new Error(NOT_AS_GIVEN);
      expected.add(key);
      assertEncodedAsGiven(value, encoded[key], NOTHING_ADDED, inPaths || key === "Paths");
    }
    for (const key of Object.keys(encoded)) {
      if (!expected.has(key) && !added.has(key)) throw new Error(NOT_AS_GIVEN);
    }
    return;
  }
  if (typeof given === "string" && typeof encoded === "string") {
    if (!sameText(given, encoded)) throw new Error(NOT_AS_GIVEN);
    return;
  }
  // Numbers and booleans as themselves; a string is never accepted for a number.
  if (!Object.is(given, encoded)) throw new Error(NOT_AS_GIVEN);
};

const NOTHING_ADDED: ReadonlySet<string> = new Set();
const SIGNATURE_FIELDS: ReadonlySet<string> = new Set(["SigningPubKey", "TxnSignature"]);

/**
 * Runs every check `signTransaction` runs except the signature itself, and
 * returns the transaction exactly as it would be encoded and signed
 * (canonical field values, X-addresses expanded, without the signature
 * fields). Show this, not the input object, to whoever approves the
 * signature.
 */
export const inspectTransaction = (
  address: string,
  transaction: PreparedTransaction,
  options?: SignTransactionOptions,
): Record<string, unknown> => {
  if (typeof address !== "string" || !XRPL_CLASSIC_ADDRESS.test(address)) throw new Error("The address is not a classic XRPL address.");
  return check(address, transaction, options).view;
};

/** A transaction that passed every check that needs no key: the library's own copy and its encoded form. */
interface CheckedTransaction {
  readonly prepared: Record<string, unknown>;
  readonly view: Record<string, unknown>;
  readonly requireSilentWarnings: boolean;
}

/**
 * The one reading of the caller's objects. Signing and inspection both
 * start here, so they accept the same transactions and see the same data.
 */
const check = (address: string, transaction: unknown, options: SignTransactionOptions | undefined): CheckedTransaction => {
  const prepared = prepare(address, transaction, options);
  const requireSilentWarnings = options?.requireSilentWarnings === true;
  const view = quietly(requireSilentWarnings, () => {
    try {
      // Check per-type rules on a copy because xrpl.js may normalise its input.
      validate(toPlain(prepared) as Record<string, unknown>);
    } catch {
      throw new Error(NOT_VALID);
    }
    try {
      return decode(encode(prepared as unknown as Transaction));
    } catch {
      throw new Error(NOT_ENCODABLE);
    }
  });
  assertEncodedAsGiven(prepared, view, NOTHING_ADDED);
  return { prepared, view, requireSilentWarnings };
};

/** Strict equality of two decoded transactions: same keys, same values, same order of array items. */
const sameDecoded = (left: unknown, right: unknown): boolean => {
  if (Array.isArray(left)) {
    return Array.isArray(right) && left.length === right.length && left.every((item, index) => sameDecoded(item, right[index]));
  }
  if (isRecord(left)) {
    if (!isRecord(right)) return false;
    const keys = Object.keys(left);
    return keys.length === Object.keys(right).length && keys.every((key) => Object.hasOwn(right, key) && sameDecoded(left[key], right[key]));
  }
  return Object.is(left, right);
};

/**
 * The master key of the wallet's own address. xrpl.js builds a regular-key
 * wallet as the regular key pair with the master account's address; that
 * is refused here.
 */
const assertMasterWallet = (wallet: unknown): void => {
  if (!isRecord(wallet) || typeof wallet.classicAddress !== "string" || typeof wallet.privateKey !== "string") {
    throw new Error("The wallet is not a wallet.");
  }
  const publicKey = wallet.publicKey;
  let address: string | undefined;
  try {
    if (typeof publicKey === "string" && ACCOUNT_PUBLIC_KEY.test(publicKey)) address = deriveAddress(publicKey);
  } catch {
    address = undefined;
  }
  if (address === undefined) throw new Error("The wallet is not a wallet.");
  if (address !== wallet.classicAddress) throw new Error("The wallet key is not the master key of its address; regular keys are not supported.");
};

/** Signs the checked copy. The signed blob must decode to exactly what inspection shows, plus the signature. */
const signChecked = (wallet: Wallet, { prepared, view, requireSilentWarnings }: CheckedTransaction): SignedTransaction => {
  if (prepared.Account !== wallet.classicAddress) throw new Error("The transaction is not for this account.");
  const { signed, encoded } = quietly(requireSilentWarnings, () => {
    try {
      const { hash, tx_blob } = wallet.sign(toPlain(prepared) as Parameters<typeof wallet.sign>[0]);
      return { signed: { hash, tx_blob }, encoded: decode(tx_blob) };
    } catch {
      // The encoder's own message quotes the offending value.
      throw new Error(NOT_ENCODABLE);
    }
  });
  assertEncodedAsGiven(prepared, encoded, SIGNATURE_FIELDS);
  if (encoded.Account !== wallet.classicAddress || encoded.SigningPubKey !== wallet.publicKey) throw new Error(NOT_AS_GIVEN);
  const { SigningPubKey: _key, TxnSignature: signature, ...body } = encoded;
  if (typeof signature !== "string" || !sameDecoded(view, body)) throw new Error(NOT_AS_GIVEN);
  return signed;
};

/**
 * Signs a fully prepared transaction as given, with the account's master
 * key. Throws if it is for another account, is not prepared, pays a Fee
 * above the cap, or would not be encoded as written. Regular keys and
 * multi-signing are not supported.
 */
export const signTransaction = (
  wallet: Wallet,
  transaction: PreparedTransaction,
  options?: SignTransactionOptions,
): SignedTransaction => {
  assertMasterWallet(wallet);
  return signChecked(wallet, check(wallet.classicAddress, transaction, options));
};

/**
 * Every ledger signing payload in xrpld (transactions "STX\0", multi-
 * signatures "SMT\0", payment channel claims "CLM\0", batches "BCH\0",
 * sponsor and counterparty signatures, validations, proposals, manifests)
 * starts with a 4-byte hash prefix of three ASCII letters and a NUL byte,
 * and ripple-keypairs signs those bytes the same way it signs a message.
 * A message without NUL can therefore never be one of those payloads, so a
 * "sign this text" request cannot be turned into a transaction signature.
 * (Payloads signed without a prefix exist outside the ledger's transaction
 * flow: validator list blobs, cross-chain witness attestations. Do not use
 * an account key in those roles.)
 */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/**
 * The message must be a string: an array or object would pass the text checks
 * through coercion and still be signed with its NUL bytes. Also refuses
 * lone UTF-16 surrogates: UTF-8 encoding would turn them into U+FFFD, so
 * the signed bytes would differ from the text shown.
 */
const NOT_A_MESSAGE = "The message is not text, is empty, contains a NUL character or is not well-formed.";

const isSafeMessage = (message: unknown): message is string =>
  typeof message === "string" && message.length > 0 && !message.includes("\u0000") && !LONE_SURROGATE.test(message);

/**
 * Signs the UTF-8 bytes of `message` with the account key (ripple-keypairs).
 * Refuses anything but a non-empty string without NUL (see isSafeMessage).
 */
export const signMessage = (wallet: Wallet, message: string): SignedMessage => {
  assertMasterWallet(wallet);
  if (!isSafeMessage(message)) throw new Error(NOT_A_MESSAGE);
  return {
    message,
    publicKey: wallet.publicKey,
    signature: sign(utf8ToHex(message), wallet.privateKey),
    signerAddress: wallet.classicAddress,
  };
};

/** The two key encodings an XRPL account uses: Ed25519 ("ED" + 32 bytes) and compressed secp256k1. */
const ACCOUNT_PUBLIC_KEY = /^(?:ED[0-9A-F]{64}|0[23][0-9A-F]{64})$/u;
const UPPER_HEX = /^(?:[0-9A-F]{2})+$/u;

/**
 * Checks a signMessage result. The key must control `address`, or, when no
 * address is given, the result's own `signerAddress`; with neither there
 * is nothing to bind the signature to and the result is false. Only the
 * canonical encodings signMessage produces are accepted (uppercase hex,
 * account key formats). A message signMessage would refuse is never valid.
 *
 * True means the master key of that address signed the text. It does not
 * consult the ledger: an account that disabled its master key still
 * verifies, and a regular key never does.
 */
export const verifyMessage = (
  signed: Pick<SignedMessage, "message" | "publicKey" | "signature"> & { signerAddress?: string },
  address?: string,
): boolean => {
  try {
    if (!isRecord(signed)) return false;
    // Each field is read once: what is checked is what is verified.
    const { message, publicKey, signature, signerAddress } = signed;
    if (!isSafeMessage(message)) return false;
    if (typeof publicKey !== "string" || !ACCOUNT_PUBLIC_KEY.test(publicKey)) return false;
    if (typeof signature !== "string" || !UPPER_HEX.test(signature)) return false;
    if (address === undefined && signerAddress === undefined) return false;
    const keyAddress = deriveAddress(publicKey);
    if (address !== undefined && keyAddress !== address) return false;
    if (signerAddress !== undefined && keyAddress !== signerAddress) return false;
    return verify(utf8ToHex(message), signature, publicKey);
  } catch {
    return false;
  }
};

/** Asked once per signature; return the account password. */
export type PasswordProvider = (address: string) => Promise<string> | string;

export interface VaultSigner {
  readonly address: string;
  signTransaction(transaction: PreparedTransaction, options?: SignTransactionOptions): Promise<SignedTransaction>;
  signMessage(message: string): Promise<SignedMessage>;
}

/**
 * A signer for one stored account. Every signature asks `getPassword`,
 * decrypts the secret for that signature only and drops it afterwards.
 * No network access: submit the returned `tx_blob` yourself.
 */
export const createVaultSigner = (vault: SeedVault, address: string, getPassword: PasswordProvider): VaultSigner => {
  if (!isRecord(vault) || typeof vault.withWallet !== "function") throw new Error("The vault is not a vault.");
  if (typeof address !== "string" || !XRPL_CLASSIC_ADDRESS.test(address)) throw new Error("The address is not a classic XRPL address.");
  if (typeof getPassword !== "function") throw new Error("The password provider is not a function.");
  return {
    address,
    signTransaction: async (transaction, options) => {
      // The caller's objects are read here, once, and everything that needs
      // no key is checked. What is signed after the password prompt is this
      // copy, under the fee limit given now: a change made to the objects
      // while the user types has no effect, and a transaction that cannot
      // be signed is refused before the password is asked for.
      const checked = check(address, transaction, options);
      return vault.withWallet(address, await getPassword(address), (wallet) => signChecked(wallet, checked));
    },
    signMessage: async (message) => {
      if (!isSafeMessage(message)) throw new Error(NOT_A_MESSAGE);
      return vault.withWallet(address, await getPassword(address), (wallet) => signMessage(wallet, message));
    },
  };
};
