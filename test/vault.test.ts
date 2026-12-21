// Only throwaway test keys: generated per run or the public BIP-39 test vector.
import { IDBFactory } from "fake-indexeddb";
import { deriveAddress, deriveKeypair, generateSeed } from "ripple-keypairs";
import { ECDSA, Wallet } from "xrpl";
import { describe, expect, it, vi } from "vitest";

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { base64ToBytes, bytesToBase64 } from "../src/base64.js";
import {
  decryptSeedVaultContainer,
  encryptSeedVaultContainer,
  parseSeedVaultContainer,
  type SeedVaultContainer,
} from "../src/container.js";
import { SeedVaultError } from "../src/errors.js";
import { parseSeedVaultBackup } from "../src/backup.js";
import { createLocalWalletSecret, deriveLocalWallet, generateLocalWalletSecret } from "../src/secret.js";
import { createSeedVault } from "../src/vault.js";
import type { SeedVaultStore } from "../src/store.js";
import { createFileStore } from "../src/stores/file.js";
import { createIndexedDbStore } from "../src/stores/indexeddb.js";
import { createMemoryStore } from "../src/stores/memory.js";

const PASSWORD = "correct horse battery staple";
const OTHER_PASSWORD = "another long passphrase ✓";
const BIP39_TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const STORES: Array<[string, () => SeedVaultStore]> = [
  ["indexeddb", () => createIndexedDbStore(() => new IDBFactory())],
  ["memory", () => createMemoryStore()],
  ["file", () => createFileStore(join(mkdtempSync(join(tmpdir(), "network-wallet-core-")), "vault.json"))],
];
const freshSeed = () => {
  const seed = Wallet.generate().seed;
  if (!seed) throw new Error("no seed");
  return seed;
};

const expectCode = async (promise: Promise<unknown>, code: SeedVaultError["code"]) => {
  const error = await promise.then(
    () => null,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(SeedVaultError);
  expect((error as SeedVaultError).code).toBe(code);
  return error as SeedVaultError;
};

const flipFirstByte = (value: string) => {
  const bytes = base64ToBytes(value);
  if (!bytes) throw new Error("bad base64");
  bytes[0] = (bytes[0] ?? 0) ^ 0xff;
  return bytesToBase64(bytes);
};

describe("local wallet generation", () => {
  it("uses a fresh 16-byte Web Crypto sample for each Ed25519 seed", async () => {
    const samples = [new Uint8Array(16).fill(0x12), new Uint8Array(16).fill(0x34)];
    const getRandomValues = vi.spyOn(globalThis.crypto, "getRandomValues");
    for (const sample of samples) {
      getRandomValues.mockImplementationOnce((bytes) => {
        expect(bytes).toBeInstanceOf(Uint8Array);
        expect(bytes?.byteLength).toBe(16);
        if (bytes instanceof Uint8Array) bytes.set(sample);
        return bytes;
      });

      const expected = Wallet.fromEntropy(sample, { algorithm: ECDSA.ed25519 });
      const secret = await generateLocalWalletSecret();
      expect(secret).toEqual({ kind: "seed", seed: expected.seed });
      expect((await deriveLocalWallet(secret)).classicAddress).toBe(expected.classicAddress);
    }
    expect(getRandomValues).toHaveBeenCalledTimes(samples.length);
  });

  it("fails when Web Crypto is unavailable", async () => {
    vi.stubGlobal("crypto", undefined);
    try {
      await expectCode(generateLocalWalletSecret(), "storage-unavailable");
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("seed vault container", () => {
  const address = "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY";
  const plaintext = () => new TextEncoder().encode("test-secret-payload");

  it("decrypts with the right password and has the required fields only", async () => {
    const container = await encryptSeedVaultContainer(address, plaintext(), PASSWORD);
    expect(Object.keys(container).sort()).toEqual(["cipher", "ciphertext", "iterations", "iv", "kdf", "salt", "version"]);
    expect(container).toMatchObject({ cipher: "AES-256-GCM", iterations: 600_000, kdf: "PBKDF2-SHA-256", version: 1 });
    expect(base64ToBytes(container.salt)).toHaveLength(16);
    expect(base64ToBytes(container.iv)).toHaveLength(12);
    const decrypted = await decryptSeedVaultContainer(address, container, PASSWORD);
    expect(new TextDecoder().decode(decrypted)).toBe("test-secret-payload");
  });

  it("uses the password exactly as typed (spaces are significant)", async () => {
    const container = await encryptSeedVaultContainer(address, plaintext(), ` ${PASSWORD} `);
    await expectCode(decryptSeedVaultContainer(address, container, PASSWORD), "decrypt-failed");
    await expect(decryptSeedVaultContainer(address, container, ` ${PASSWORD} `)).resolves.toBeInstanceOf(Uint8Array);
  });

  it("refuses a wrong password with a message that reveals nothing", async () => {
    const container = await encryptSeedVaultContainer(address, plaintext(), PASSWORD);
    const error = await expectCode(decryptSeedVaultContainer(address, container, OTHER_PASSWORD), "decrypt-failed");
    expect(error.message).toBe("Wrong password or damaged wallet data.");
    expect(error.message).not.toContain(container.ciphertext);
    expect(error.cause).toBeUndefined();
  });

  it("detects altered ciphertext, IV, salt or a container moved to another address", async () => {
    const container = await encryptSeedVaultContainer(address, plaintext(), PASSWORD);
    for (const field of ["ciphertext", "iv", "salt"] as const) {
      await expectCode(
        decryptSeedVaultContainer(address, { ...container, [field]: flipFirstByte(container[field]) }, PASSWORD),
        "decrypt-failed",
      );
    }
    await expectCode(decryptSeedVaultContainer("rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH", container, PASSWORD), "decrypt-failed");
  });

  it("draws a new 16-byte salt and 12-byte IV for every encryption", async () => {
    const containers = await Promise.all(
      Array.from({ length: 4 }, () => encryptSeedVaultContainer(address, plaintext(), PASSWORD)),
    );
    expect(new Set(containers.map((entry) => entry.salt)).size).toBe(4);
    expect(new Set(containers.map((entry) => entry.iv)).size).toBe(4);
    expect(new Set(containers.map((entry) => entry.ciphertext)).size).toBe(4);
  });

  it("validates format, sizes and parameters before decrypting", async () => {
    const container = await encryptSeedVaultContainer(address, plaintext(), PASSWORD);
    const invalid: unknown[] = [
      null,
      "string",
      { ...container, version: 2 },
      { ...container, kdf: "scrypt" },
      { ...container, cipher: "AES-128-CBC" },
      { ...container, iterations: 1_000 },
      { ...container, iterations: 600_000.5 },
      { ...container, iterations: 50_000_000 },
      { ...container, salt: bytesToBase64(new Uint8Array(8)) },
      { ...container, iv: bytesToBase64(new Uint8Array(16)) },
      { ...container, iv: "not base64!" },
      { ...container, ciphertext: bytesToBase64(new Uint8Array(16)) },
      { ...container, ciphertext: bytesToBase64(new Uint8Array(10_000)) },
      { ...container, extra: "smuggled" },
      (({ iv: _iv, ...rest }) => rest)(container),
    ];
    for (const value of invalid) {
      expect(() => parseSeedVaultContainer(value)).toThrow(SeedVaultError);
      await expectCode(decryptSeedVaultContainer(address, value, PASSWORD), "invalid-container");
    }
  });

  it("refuses to encrypt below the PBKDF2 baseline", async () => {
    await expectCode(encryptSeedVaultContainer(address, plaintext(), PASSWORD, { iterations: 100_000 }), "invalid-container");
  });
});

describe("local wallet secrets", () => {
  it("derives the ripple-keypairs address for ed25519 and secp256k1 family seeds", async () => {
    for (const algorithm of ["ed25519", "ecdsa-secp256k1"] as const) {
      const seed = generateSeed({ algorithm });
      const wallet = await deriveLocalWallet(await createLocalWalletSecret({ type: "seed", value: ` ${seed} ` }));
      expect(wallet.classicAddress).toBe(deriveAddress(deriveKeypair(seed).publicKey));
    }
  });

  it("derives the xrpl.js address for the BIP-39 test mnemonic, case-insensitively", async () => {
    const secret = await createLocalWalletSecret({ type: "mnemonic", value: BIP39_TEST_MNEMONIC.toUpperCase().split(" ") });
    const wallet = await deriveLocalWallet(secret);
    expect(wallet.classicAddress).toBe(Wallet.fromMnemonic(BIP39_TEST_MNEMONIC).classicAddress);
    const withPassphrase = await deriveLocalWallet(
      await createLocalWalletSecret({ passphrase: "TREZOR", type: "mnemonic", value: BIP39_TEST_MNEMONIC.split(" ") }),
    );
    expect(withPassphrase.classicAddress).not.toBe(wallet.classicAddress);
    // The passphrase is used exactly as typed: surrounding spaces are part of it.
    const spaced = await createLocalWalletSecret({ passphrase: " TREZOR ", type: "mnemonic", value: BIP39_TEST_MNEMONIC.split(" ") });
    expect(spaced).toMatchObject({ passphrase: " TREZOR " });
    expect((await deriveLocalWallet(spaced)).classicAddress).not.toBe(withPassphrase.classicAddress);
  });

  it("refuses a mnemonic with a bad checksum", async () => {
    const words = BIP39_TEST_MNEMONIC.split(" ");
    words[11] = "abandon";
    await expectCode(createLocalWalletSecret({ type: "mnemonic", value: words }), "invalid-secret");
    // A stored record with such words (written by other code) still fails when it is opened.
    await expectCode(deriveLocalWallet({ kind: "mnemonic", passphrase: "", words }), "invalid-secret");
  });

  it("derives hex private keys for ed25519 and secp256k1 (with and without 00, with 0x)", async () => {
    const ed = Wallet.generate(ECDSA.ed25519);
    const secp = Wallet.generate(ECDSA.secp256k1);
    const cases = [
      [ed.privateKey, ed.classicAddress],
      [secp.privateKey, secp.classicAddress],
      [secp.privateKey.slice(2), secp.classicAddress],
      [`0x${secp.privateKey.slice(2).toLowerCase()}`, secp.classicAddress],
    ] as const;
    for (const [value, address] of cases) {
      const wallet = await deriveLocalWallet(await createLocalWalletSecret({ type: "hex", value }));
      expect(wallet.classicAddress).toBe(address);
    }
  });

  it("turns Xaman Secret Numbers into their secp256k1 family seed", async () => {
    // Random entropy, XLS-12 checksum digit per group (value * (2i+1) mod 9).
    const entropy = crypto.getRandomValues(new Uint8Array(16));
    const numbers = Array.from({ length: 8 }, (_, index) => {
      const value = ((entropy[index * 2] ?? 0) << 8) | (entropy[index * 2 + 1] ?? 0);
      return `${String(value).padStart(5, "0")}${(value * (index * 2 + 1)) % 9}`;
    });
    const secret = await createLocalWalletSecret({ type: "xaman", value: numbers });
    expect(secret.kind).toBe("seed");
    // XLS-12: the entropy becomes a secp256k1 family seed.
    const expected = deriveAddress(deriveKeypair(generateSeed({ algorithm: "ecdsa-secp256k1", entropy })).publicKey);
    expect((await deriveLocalWallet(secret)).classicAddress).toBe(expected);
    numbers[0] = `${numbers[0]?.slice(0, 5)}${(Number(numbers[0]?.slice(5)) + 1) % 10}`;
    await expectCode(createLocalWalletSecret({ type: "xaman", value: numbers }), "invalid-secret");
  });
});

describe.each(STORES)("seed vault (%s store)", (_name, newStore) => {
  const setup = () => {
    const store = newStore();
    return { store, vault: createSeedVault(store) };
  };

  it("stores only the encrypted container and signs with the decrypted wallet", async () => {
    const { store, vault } = setup();
    const seed = freshSeed();
    const { address } = await vault.save({ kind: "seed", seed }, PASSWORD);
    const record = await store.get(address);
    expect(record?.address).toBe(address);
    expect(JSON.stringify(record)).not.toContain(seed);
    expect(JSON.stringify(record)).not.toContain(PASSWORD);

    const tx = { Account: address, Fee: "12", Sequence: 1, TransactionType: "AccountSet" as const };
    const signed = await vault.withWallet(address, PASSWORD, (wallet) => wallet.sign(tx));
    expect(signed.tx_blob).toMatch(/^[0-9A-F]+$/u);
    expect(signed.tx_blob).toBe(Wallet.fromSeed(seed).sign(tx).tx_blob);
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(seed);
  });

  it("refuses a wrong password everywhere without changing the record", async () => {
    const { store, vault } = setup();
    const { address } = await vault.save({ kind: "seed", seed: freshSeed() }, PASSWORD);
    const before = await store.get(address);
    let used = false;
    await expectCode(vault.withWallet(address, OTHER_PASSWORD, () => (used = true)), "decrypt-failed");
    await expectCode(vault.reveal(address, OTHER_PASSWORD), "decrypt-failed");
    await expectCode(vault.changePassword(address, OTHER_PASSWORD, "brand new password!"), "decrypt-failed");
    expect(used).toBe(false);
    expect(await store.get(address)).toEqual(before);
  });

  it("fails on a tampered stored ciphertext", async () => {
    const { store, vault } = setup();
    const { address } = await vault.save({ kind: "seed", seed: freshSeed() }, PASSWORD);
    const record = await store.get(address);
    if (!record) throw new Error("missing");
    await store.overwrite({ address, container: { ...record.container, ciphertext: flipFirstByte(record.container.ciphertext) } });
    await expectCode(vault.reveal(address, PASSWORD), "decrypt-failed");
  });

  it("does not overwrite an existing wallet without an explicit choice", async () => {
    const { store, vault } = setup();
    const seed = freshSeed();
    const { address } = await vault.save({ kind: "seed", seed }, PASSWORD);
    const before = await store.get(address);
    await expectCode(vault.save({ kind: "seed", seed }, OTHER_PASSWORD), "exists");
    expect(await store.get(address)).toEqual(before);
    await vault.save({ kind: "seed", seed }, OTHER_PASSWORD, { overwrite: true });
    await expect(vault.reveal(address, OTHER_PASSWORD)).resolves.toBe(seed);
  });

  it("changes the password with a new salt and IV; the old password stops working", async () => {
    const { store, vault } = setup();
    const seed = freshSeed();
    const { address } = await vault.save({ kind: "seed", seed }, PASSWORD);
    const change = await vault.changePassword(address, PASSWORD, OTHER_PASSWORD);
    expect(change.next.salt).not.toBe(change.previous.salt);
    expect(change.next.iv).not.toBe(change.previous.iv);
    expect((await store.get(address))?.container).toEqual(change.next);
    await expectCode(vault.reveal(address, PASSWORD), "decrypt-failed");
    await expect(vault.reveal(address, OTHER_PASSWORD)).resolves.toBe(seed);

    await vault.revertPasswordChange(change);
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(seed);
  });

  it("keeps the original record when the replacement write fails", async () => {
    const store = newStore();
    const failingStore: SeedVaultStore = {
      ...store,
      replace: async () => {
        throw new SeedVaultError("storage-unavailable");
      },
    };
    const seed = freshSeed();
    const { address } = await createSeedVault(store).save({ kind: "seed", seed }, PASSWORD);
    const before = await store.get(address);
    await expectCode(createSeedVault(failingStore).changePassword(address, PASSWORD, OTHER_PASSWORD), "storage-unavailable");
    expect(await store.get(address)).toEqual(before);
    await expect(createSeedVault(store).reveal(address, PASSWORD)).resolves.toBe(seed);
  });

  it("refuses a compare-and-swap against a stale record (another writer changed it)", async () => {
    const { store, vault } = setup();
    const { address } = await vault.save({ kind: "seed", seed: freshSeed() }, PASSWORD);
    const original = (await store.get(address))?.container as SeedVaultContainer;
    await vault.changePassword(address, PASSWORD, OTHER_PASSWORD);
    const current = await store.get(address);
    await expectCode(store.replace(address, original, original), "conflict");
    expect(await store.get(address)).toEqual(current);
  });

  it("exports a backup and imports it only after it decrypts", async () => {
    const source = setup();
    const target = setup();
    const seed = freshSeed();
    const { address } = await source.vault.save({ kind: "seed", seed }, PASSWORD);
    const backup = await source.vault.exportBackup(address);
    expect(backup).not.toContain(seed);
    expect(parseSeedVaultBackup(backup).address).toBe(address);

    await expectCode(target.vault.importBackup(backup, OTHER_PASSWORD), "decrypt-failed");
    expect(await target.vault.has(address)).toBe(false);

    const parsed = JSON.parse(backup) as { container: SeedVaultContainer };
    parsed.container.ciphertext = flipFirstByte(parsed.container.ciphertext);
    await expectCode(target.vault.importBackup(JSON.stringify(parsed), PASSWORD), "decrypt-failed");
    await expectCode(target.vault.importBackup("{\"format\":\"nope\"}", PASSWORD), "invalid-container");
    expect(await target.vault.has(address)).toBe(false);

    await expect(target.vault.importBackup(backup, PASSWORD)).resolves.toEqual({ address });
    await expect(target.vault.reveal(address, PASSWORD)).resolves.toBe(seed);
    await expectCode(target.vault.importBackup(backup, PASSWORD), "exists");
  });

  it("refuses a backup whose address the secret does not control", async () => {
    const { vault } = setup();
    const { address } = await vault.save({ kind: "seed", seed: freshSeed() }, PASSWORD);
    const backup = JSON.parse(await vault.exportBackup(address)) as { address: string };
    backup.address = Wallet.generate().classicAddress;
    // The address is AES-GCM additional data: a swapped address fails decryption.
    await expectCode(setup().vault.importBackup(JSON.stringify(backup), PASSWORD), "decrypt-failed");
  });

  it("reports a missing record", async () => {
    await expectCode(setup().vault.reveal("rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY", PASSWORD), "not-found");
  });
});
