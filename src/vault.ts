import type { Wallet } from "xrpl";

import {
  decryptSeedVaultContainer,
  encryptSeedVaultContainer,
  isSameSeedVaultContainer,
  type EncryptOptions,
  type SeedVaultContainer,
} from "./container.js";
import { parseSeedVaultBackup, serializeSeedVaultBackup } from "./backup.js";
import { isClassicAddress, SEED_VAULT_PASSWORD_MINIMUM_LENGTH } from "./constants.js";
import { parseSeedVaultContainer } from "./container.js";
import { SeedVaultError } from "./errors.js";
import {
  decodeLocalWalletSecret,
  deriveLocalWallet,
  encodeLocalWalletSecret,
  forgetLocalWalletSecret,
  formatLocalWalletSecret,
  type LocalWalletSecret,
} from "./secret.js";
import type { SeedVaultStore } from "./store.js";

export interface NewPasswordOptions extends EncryptOptions {
  /**
   * Accept a password shorter than SEED_VAULT_PASSWORD_MINIMUM_LENGTH.
   * Only for callers that enforce their own policy.
   */
  allowWeakPassword?: boolean;
}

export interface SeedVaultSaveOptions extends NewPasswordOptions {
  /** Replace an existing record. Set it only after the user chose to. */
  overwrite?: boolean;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/** Code points, not UTF-16 units: an emoji counts as one character. */
const checkNewPassword = (password: string, options: NewPasswordOptions) => {
  // A non-string (undefined, an un-awaited promise) would be encrypted under
  // its text form; an empty password is refused whatever the options say.
  if (typeof password !== "string" || password.length === 0) throw new SeedVaultError("weak-password");
  // A lone surrogate is encoded as U+FFFD: several different "passwords" would open the container.
  if (LONE_SURROGATE.test(password)) throw new SeedVaultError("weak-password");
  // HMAC pads a short key with zero bytes, so NUL characters at the end of a
  // password add nothing: "secret\0" and "secret" derive the same key.
  if (password.includes("\u0000")) throw new SeedVaultError("weak-password");
  if (options.allowWeakPassword !== true && Array.from(password).length < SEED_VAULT_PASSWORD_MINIMUM_LENGTH) {
    throw new SeedVaultError("weak-password");
  }
};

export interface SeedVaultPasswordChange {
  address: string;
  previous: SeedVaultContainer;
  next: SeedVaultContainer;
}

export interface SeedVault {
  has(address: string): Promise<boolean>;
  listAddresses(): Promise<string[]>;
  /** Address the secret controls, without storing anything. */
  addressOf(secret: LocalWalletSecret): Promise<string>;
  /**
   * Encrypts and stores the secret, then reads the record back and checks
   * it is exactly what was written. "storage-unavailable" from that check
   * means the state is unknown: for a new address ask `has`; for an
   * overwrite compare `exportBackup` with what you expect. Refuses
   * ("exists") to replace a stored address unless `overwrite`.
   */
  save(secret: LocalWalletSecret, password: string, options?: SeedVaultSaveOptions): Promise<{ address: string }>;
  /**
   * Decrypts the address's secret for the length of `use` only: the
   * decrypted bytes are wiped and the secret's references dropped when it
   * settles, whatever the outcome. Never hand the wallet out of `use`.
   */
  withWallet<T>(address: string, password: string, use: (wallet: Wallet) => Promise<T> | T): Promise<T>;
  /** The secret as text (seed, mnemonic words or hex key). */
  reveal(address: string, password: string): Promise<string>;
  /**
   * Re-encrypts under a new password with a new salt and IV and swaps the
   * record atomically. The old record stays as is on any failure. Copies of
   * the old container (backups, the returned `previous`) still open with
   * the old password: a password change does not revoke them.
   */
  changePassword(address: string, oldPassword: string, newPassword: string, options?: NewPasswordOptions): Promise<SeedVaultPasswordChange>;
  /**
   * Puts `change.previous` back, e.g. when a dependent remote update failed.
   * Pass the object `changePassword` returned: `previous` is stored as given
   * (its format is checked, not whether it opens).
   */
  revertPasswordChange(change: SeedVaultPasswordChange): Promise<void>;
  exportBackup(address: string): Promise<string>;
  /**
   * Checks the backup decrypts with `password` and controls its address
   * before anything is stored; refuses ("exists") to replace a stored
   * address unless `overwrite`.
   */
  importBackup(text: string, password: string, options?: { overwrite?: boolean }): Promise<{ address: string }>;
  /** Deletes the record; "not-found" when there is none, also for the later of two overlapping calls. */
  remove(address: string): Promise<void>;
}

const openSecret = async (address: string, container: unknown, password: string): Promise<LocalWalletSecret> => {
  const plaintext = await decryptSeedVaultContainer(address, container, password);
  try {
    return decodeLocalWalletSecret(plaintext);
  } finally {
    plaintext.fill(0);
  }
};

/** The secret's wallet, refusing one that controls another address than its record. */
const walletFor = async (address: string, secret: LocalWalletSecret): Promise<Wallet> => {
  const wallet = await deriveLocalWallet(secret);
  if (wallet.classicAddress !== address) throw new SeedVaultError("invalid-secret");
  return wallet;
};

const STORE_METHODS = ["get", "listAddresses", "add", "replace", "overwrite", "remove"] as const;

/** A vault over any store: IndexedDB in the browser, a file or memory in Node. */
export const createSeedVault = (store: SeedVaultStore): SeedVault => {
  const given: unknown = store;
  if (
    typeof given !== "object" ||
    given === null ||
    STORE_METHODS.some((method) => typeof (given as Record<string, unknown>)[method] !== "function")
  ) {
    throw new SeedVaultError("storage-unavailable");
  }
  const getRecord = async (address: string) => {
    if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
    const record = await store.get(address);
    if (!record) throw new SeedVaultError("not-found");
    return record;
  };

  return {
    has: async (address) => {
      if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
      return (await store.get(address)) !== null;
    },
    listAddresses: () => store.listAddresses(),
    addressOf: async (secret) => (await deriveLocalWallet(secret)).classicAddress,
    save: async (secret, password, optionsGiven) => {
      const options = optionsGiven ?? {};
      checkNewPassword(password, options);
      const plaintext = encodeLocalWalletSecret(secret);
      let address: string;
      let container: SeedVaultContainer;
      try {
        // Exactly what a later unlock will read back: a secret the decoder
        // would refuse is refused now, not after the user discarded it.
        const decoded = decodeLocalWalletSecret(plaintext);
        try {
          address = (await deriveLocalWallet(decoded)).classicAddress;
        } finally {
          forgetLocalWalletSecret(decoded);
        }
        if (options.overwrite !== true && (await store.get(address))) throw new SeedVaultError("exists");
        container = await encryptSeedVaultContainer(address, plaintext, password, options);
      } finally {
        plaintext.fill(0);
      }
      if (options.overwrite === true) await store.overwrite({ address, container });
      else await store.add({ address, container });
      const stored = await store.get(address);
      if (!stored || !isSameSeedVaultContainer(stored.container, container)) {
        throw new SeedVaultError("storage-unavailable");
      }
      return { address };
    },
    withWallet: async (address, password, use) => {
      // Before anything is decrypted.
      if (typeof use !== "function") throw new SeedVaultError("invalid-secret");
      const record = await getRecord(address);
      let secret: LocalWalletSecret | null = await openSecret(address, record.container, password);
      let wallet: Wallet | null = null;
      try {
        wallet = await walletFor(address, secret);
        return await use(wallet);
      } finally {
        forgetLocalWalletSecret(secret);
        secret = null;
        wallet = null;
      }
    },
    reveal: async (address, password) => {
      const record = await getRecord(address);
      const secret = await openSecret(address, record.container, password);
      try {
        await walletFor(address, secret);
        return formatLocalWalletSecret(secret);
      } finally {
        forgetLocalWalletSecret(secret);
      }
    },
    changePassword: async (address, oldPassword, newPassword, optionsGiven) => {
      const options = optionsGiven ?? {};
      checkNewPassword(newPassword, options);
      const record = await getRecord(address);
      const secret = await openSecret(address, record.container, oldPassword);
      let next: SeedVaultContainer;
      try {
        await walletFor(address, secret);
        const plaintext = encodeLocalWalletSecret(secret);
        try {
          next = await encryptSeedVaultContainer(address, plaintext, newPassword, options);
        } finally {
          plaintext.fill(0);
        }
      } finally {
        forgetLocalWalletSecret(secret);
      }
      // Proves the new container opens with the new password before the old one is replaced.
      forgetLocalWalletSecret(await openSecret(address, next, newPassword));
      await store.replace(address, record.container, next);
      return { address, next, previous: record.container };
    },
    revertPasswordChange: async (change) => {
      if (typeof change !== "object" || change === null || !isClassicAddress(change.address)) {
        throw new SeedVaultError("invalid-container");
      }
      await store.replace(change.address, parseSeedVaultContainer(change.next), parseSeedVaultContainer(change.previous));
    },
    exportBackup: async (address) => serializeSeedVaultBackup(address, (await getRecord(address)).container),
    importBackup: async (text, password, optionsGiven) => {
      const options = optionsGiven ?? {};
      const backup = parseSeedVaultBackup(text);
      const secret = await openSecret(backup.address, backup.container, password);
      try {
        await walletFor(backup.address, secret);
      } finally {
        forgetLocalWalletSecret(secret);
      }
      const record = { address: backup.address, container: backup.container };
      if (options.overwrite === true) await store.overwrite(record);
      else await store.add(record);
      const stored = await store.get(backup.address);
      if (!stored || !isSameSeedVaultContainer(stored.container, backup.container)) {
        throw new SeedVaultError("storage-unavailable");
      }
      return { address: backup.address };
    },
    remove: async (address) => {
      if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
      await store.remove(address);
    },
  };
};
