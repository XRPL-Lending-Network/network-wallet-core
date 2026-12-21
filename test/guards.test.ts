// Tests written against specific security checks: each fails if its check is removed.
// Only throwaway keys and passwords.
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { IDBFactory } from "fake-indexeddb";
import { ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

import { serializeSeedVaultBackup } from "../src/backup.js";
import { encryptSeedVaultContainer, type SeedVaultContainer } from "../src/container.js";
import { encodeLocalWalletSecret } from "../src/secret.js";
import { signTransaction, type PreparedTransaction } from "../src/signing.js";
import type { SeedVaultStore } from "../src/store.js";
import { createFileStore } from "../src/stores/file.js";
import { createIndexedDbStore } from "../src/stores/indexeddb.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const keyA = () => Wallet.fromEntropy(new Uint8Array(16).fill(21), { algorithm: ECDSA.ed25519 });
const keyB = () => Wallet.fromEntropy(new Uint8Array(16).fill(22), { algorithm: ECDSA.ed25519 });
const tempPath = () => join(mkdtempSync(join(tmpdir(), "network-wallet-core-")), "vault.json");

/** A container that decrypts fine for `address` but holds another account's key. */
const mismatchedContainer = async (): Promise<{ address: string; container: SeedVaultContainer }> => {
  const address = keyA().classicAddress;
  const plaintext = encodeLocalWalletSecret({ kind: "seed", seed: keyB().seed! });
  return { address, container: await encryptSeedVaultContainer(address, plaintext, PASSWORD) };
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a secret must control its record's address", () => {
  it("importBackup refuses a backup whose key controls another address", async () => {
    const { address, container } = await mismatchedContainer();
    const vault = createSeedVault(createMemoryStore());
    await expect(vault.importBackup(serializeSeedVaultBackup(address, container), PASSWORD)).rejects.toMatchObject({
      code: "invalid-secret",
    });
    expect(await vault.listAddresses()).toEqual([]);
  });

  it("withWallet and reveal refuse a stored record whose key controls another address", async () => {
    const record = await mismatchedContainer();
    const vault = createSeedVault(createMemoryStore([record]));
    await expect(vault.withWallet(record.address, PASSWORD, () => "signed")).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(vault.reveal(record.address, PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(vault.changePassword(record.address, PASSWORD, `${PASSWORD}!`)).rejects.toMatchObject({ code: "invalid-secret" });
  });
});

describe("vault write checks", () => {
  it("save reports a store that did not keep what was written", async () => {
    const base = createMemoryStore();
    const lying: SeedVaultStore = { ...base, add: async () => undefined };
    await expect(createSeedVault(lying).save({ kind: "seed", seed: keyA().seed! }, PASSWORD)).rejects.toMatchObject({
      code: "storage-unavailable",
    });
  });

  it("changePassword keeps the old record when the new container does not open", async () => {
    const store = createMemoryStore();
    const vault = createSeedVault(store);
    const seed = keyA().seed!;
    const { address } = await vault.save({ kind: "seed", seed }, PASSWORD);
    const before = await store.get(address);
    const subtle = globalThis.crypto.subtle;
    const realEncrypt = subtle.encrypt.bind(subtle);
    vi.spyOn(subtle, "encrypt").mockImplementation(async (...args: Parameters<SubtleCrypto["encrypt"]>) => {
      const out = new Uint8Array(await realEncrypt(...args));
      out[0] = (out[0] ?? 0) ^ 0xff;
      return out.buffer;
    });
    await expect(vault.changePassword(address, PASSWORD, `${PASSWORD}!`)).rejects.toMatchObject({ code: "decrypt-failed" });
    vi.restoreAllMocks();
    expect(await store.get(address)).toEqual(before);
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(seed);
  });

  it("counts password length in characters, not UTF-16 units", async () => {
    const vault = createSeedVault(createMemoryStore());
    const sevenEmoji = "\u{1F600}".repeat(7);
    await expect(vault.save({ kind: "seed", seed: keyA().seed! }, sevenEmoji)).rejects.toMatchObject({ code: "weak-password" });
    await expect(vault.save({ kind: "seed", seed: keyA().seed! }, `${sevenEmoji}x`)).resolves.toMatchObject({
      address: keyA().classicAddress,
    });
  });
});

describe("size and format limits on untrusted data", () => {
  it("refuses an oversized backup before parsing it", async () => {
    const { address, container } = await mismatchedContainer();
    const padded = serializeSeedVaultBackup(address, container).replace("{", `{${" ".repeat(16_384)}`);
    await expect(createSeedVault(createMemoryStore()).importBackup(padded, PASSWORD)).rejects.toMatchObject({
      code: "invalid-container",
    });
  });

  it("refuses a backup with a malformed address", async () => {
    const { container } = await mismatchedContainer();
    await expect(
      createSeedVault(createMemoryStore()).importBackup(
        JSON.stringify({ format: "xrpl-seed-vault-backup", version: 1, address: "not-an-address", container }),
        PASSWORD,
      ),
    ).rejects.toMatchObject({ code: "invalid-container" });
  });

  it("refuses an oversized vault file", async () => {
    const path = tempPath();
    // Valid JSON in the right format, padded with whitespace: only its size is wrong.
    const body = JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: {} });
    writeFileSync(path, body + " ".repeat(4 * 1024 * 1024 - body.length));
    await expect(createFileStore(path).listAddresses()).resolves.toEqual([]);
    writeFileSync(path, body + " ".repeat(4 * 1024 * 1024 - body.length + 1));
    await expect(createFileStore(path).listAddresses()).rejects.toMatchObject({ code: "invalid-container" });
  });

  it("refuses a vault file with a malformed address key", async () => {
    const path = tempPath();
    const { container } = await mismatchedContainer();
    writeFileSync(path, JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: { "not-an-address": container } }));
    await expect(createFileStore(path).listAddresses()).rejects.toMatchObject({ code: "invalid-container" });
  });

  it("validates records read back from IndexedDB", async () => {
    const factory = new IDBFactory();
    const store = createIndexedDbStore(() => factory);
    await store.listAddresses(); // creates the database
    await new Promise<void>((resolve, reject) => {
      const open = factory.open("xrpl-seed-vault", 1);
      open.onsuccess = () => {
        const tx = open.result.transaction("wallets", "readwrite");
        tx.objectStore("wallets").put({ address: keyA().classicAddress, container: { version: 1, kdf: "none" } });
        tx.oncomplete = () => {
          open.result.close();
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
      open.onerror = () => reject(open.error);
    });
    await expect(store.get(keyA().classicAddress)).rejects.toMatchObject({ code: "invalid-container" });
  });
});

describe("file store", () => {
  it("serialises concurrent writers so that none of them conflicts", async () => {
    const path = tempPath();
    const { container } = await mismatchedContainer();
    const addresses = Array.from(
      { length: 8 },
      (_, index) => Wallet.fromEntropy(new Uint8Array(16).fill(40 + index), { algorithm: ECDSA.ed25519 }).classicAddress,
    );
    // Separate instances, like separate processes: only the lock file orders them.
    await Promise.all(addresses.map((address) => createFileStore(path).add({ address, container })));
    expect(await createFileStore(path).listAddresses()).toEqual([...addresses].sort());
  }, 60_000);

  it.skipIf(process.platform === "win32")("writes the vault file with mode 0600", async () => {
    const path = tempPath();
    await createSeedVault(createFileStore(path)).save({ kind: "seed", seed: keyA().seed! }, PASSWORD);
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it("stores only encrypted containers in the file", async () => {
    const path = tempPath();
    const seed = keyA().seed!;
    await createSeedVault(createFileStore(path)).save({ kind: "seed", seed }, PASSWORD);
    const text = readFileSync(path, "utf8");
    expect(text).not.toContain(seed);
    expect(text).not.toContain(PASSWORD);
  });
});

describe("transaction field types", () => {
  const prepared = (extra: Record<string, unknown>): PreparedTransaction =>
    ({
      Account: keyA().classicAddress,
      Fee: "12",
      Sequence: 1,
      LastLedgerSequence: 9,
      TransactionType: "AccountSet",
      ...extra,
    }) as PreparedTransaction;

  it("refuses a numeric Fee (the cap compares drops as a string of digits)", () => {
    expect(() => signTransaction(keyA(), prepared({ Fee: 12 }))).toThrow(/whole number/u);
  });

  it("refuses an invalid maxFeeDrops instead of throwing a parser error", () => {
    expect(() => signTransaction(keyA(), prepared({}), { maxFeeDrops: "lots" })).toThrow(/maxFeeDrops/u);
  });
});
