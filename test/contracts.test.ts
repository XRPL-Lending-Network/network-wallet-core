// Behaviour every store and entry point must share: removal, duplicates,
// backup detection, import limits, signer order. Only throwaway keys.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import vm from "node:vm";

import * as bip39 from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english";
import { wordlist as spanish } from "@scure/bip39/wordlists/spanish";
import { IDBFactory } from "fake-indexeddb";
import { ECDSA, Wallet } from "xrpl";
import { describe, expect, it } from "vitest";

import { isSeedVaultBackupText, parseSeedVaultBackup } from "../src/backup.js";
import { SEED_VAULT_DB_NAME } from "../src/constants.js";
import { createLocalWalletSecret, encodeLocalWalletSecret } from "../src/secret.js";
import { createVaultSigner, inspectTransaction, signTransaction, type PreparedTransaction } from "../src/signing.js";
import type { SeedVaultStore } from "../src/store.js";
import { createFileStore } from "../src/stores/file.js";
import { createIndexedDbStore } from "../src/stores/indexeddb.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const key = (fill: number) => Wallet.fromEntropy(new Uint8Array(16).fill(fill), { algorithm: ECDSA.ed25519 });
const tempDir = () => mkdtempSync(join(tmpdir(), "network-wallet-core-"));
const untyped = <T>(value: unknown) => value as T;
const stores = (): Array<[string, SeedVaultStore]> => {
  const factory = new IDBFactory();
  return [
    ["memory", createMemoryStore()],
    ["indexeddb", createIndexedDbStore(() => factory)],
    ["file", createFileStore(join(tempDir(), "vault.json"))],
  ];
};

describe("removing a record", () => {
  it.each(stores())("%s: a missing record is not-found, also for the store itself", async (_name, store) => {
    await expect(store.remove(key(1).classicAddress)).rejects.toMatchObject({ code: "not-found" });
    await expect(createSeedVault(store).remove(key(1).classicAddress)).rejects.toMatchObject({ code: "not-found" });
  });

  it.each(stores())("%s: of two overlapping calls exactly one deletes", async (_name, store) => {
    const vault = createSeedVault(store);
    const { address } = await vault.save({ kind: "seed", seed: key(2).seed! }, PASSWORD);
    const other = await vault.save({ kind: "seed", seed: key(3).seed! }, PASSWORD);
    for (let round = 0; round < 5; round += 1) {
      const results = await Promise.allSettled([vault.remove(address), vault.remove(address)]);
      const codes = results.map((result) => (result.status === "fulfilled" ? "ok" : (result.reason as { code?: string }).code));
      expect(codes.sort()).toEqual(["not-found", "ok"]);
      expect(await vault.has(address)).toBe(false);
      await expect(vault.remove(address)).rejects.toMatchObject({ code: "not-found" });
      expect(await vault.listAddresses()).toEqual([other.address]);
      await vault.save({ kind: "seed", seed: key(2).seed! }, PASSWORD);
    }
  });
});

describe("memory store", () => {
  it("refuses two versions of one address at construction, in either order", async () => {
    const vault = createSeedVault(createMemoryStore());
    const { address } = await vault.save({ kind: "seed", seed: key(4).seed! }, PASSWORD);
    const change = await vault.changePassword(address, PASSWORD, `${PASSWORD}!`);
    const first = { address, container: change.previous };
    const second = { address, container: change.next };
    expect(() => createMemoryStore([first, second])).toThrowError(expect.objectContaining({ code: "exists" }));
    expect(() => createMemoryStore([second, first])).toThrowError(expect.objectContaining({ code: "exists" }));
    await expect(createMemoryStore([second]).listAddresses()).resolves.toEqual([address]);
  });
});

describe("backup detection", () => {
  it("recognises every JSON spelling the parser accepts", async () => {
    const vault = createSeedVault(createMemoryStore());
    const { address } = await vault.save({ kind: "seed", seed: key(5).seed! }, PASSWORD);
    const text = await vault.exportBackup(address);
    const backup = parseSeedVaultBackup(text);
    const spellings = [
      text,
      JSON.stringify(backup),
      `\uFEFF${text}`,
      text.replaceAll("\n", "\r\n"),
      JSON.stringify({ container: backup.container, address: backup.address, version: backup.version, format: backup.format }),
      JSON.stringify({ ...backup, label: "savings" }),
      // The same string with its hyphens written as JSON escapes.
      text.replace(backup.format, backup.format.replaceAll("-", "\\u002d")),
    ];
    for (const spelling of spellings) {
      expect(parseSeedVaultBackup(spelling)).toEqual(backup);
      expect(isSeedVaultBackupText(spelling)).toBe(true);
    }
    for (const other of ["", "{", "[]", "null", JSON.stringify({ format: "something-else" }), `"${backup.format}"`, untyped<string>(5)]) {
      expect(isSeedVaultBackupText(other)).toBe(false);
    }
  });
});

describe("mnemonic import", () => {
  it("takes the English word list only, and says so before a password is needed", async () => {
    const words = bip39.generateMnemonic(spanish, 128).normalize("NFKD").split(" ");
    await expect(createLocalWalletSecret({ type: "mnemonic", value: words })).rejects.toMatchObject({ code: "invalid-secret" });
    const good = bip39.generateMnemonic(english, 128).split(" ");
    await expect(createLocalWalletSecret({ type: "mnemonic", value: good })).resolves.toMatchObject({ kind: "mnemonic" });
    // English words, wrong checksum.
    await expect(createLocalWalletSecret({ type: "mnemonic", value: Array.from({ length: 12 }, () => "abandon") })).rejects.toMatchObject({
      code: "invalid-secret",
    });
  });

  it("refuses a passphrase too long to store when the secret is created, not when it is saved", async () => {
    const words = bip39.generateMnemonic(english, 128).split(" ");
    const size = (passphrase: string) => encodeLocalWalletSecret({ kind: "mnemonic", passphrase, words }).length;
    const room = 4096 - size("");
    const vault = createSeedVault(createMemoryStore());
    const fits = await createLocalWalletSecret({ type: "mnemonic", value: words, passphrase: "a".repeat(room) });
    const { address } = await vault.save(fits, PASSWORD);
    await expect(vault.reveal(address, PASSWORD)).resolves.toContain("a".repeat(room));
    await expect(createLocalWalletSecret({ type: "mnemonic", value: words, passphrase: "a".repeat(room + 1) })).rejects.toMatchObject({
      code: "invalid-secret",
    });
    // The limit is in bytes: a thousand emoji are four thousand of them.
    await expect(createLocalWalletSecret({ type: "mnemonic", value: words, passphrase: "\u{1F600}".repeat(1000) })).rejects.toMatchObject({
      code: "invalid-secret",
    });
  });
});

describe("file store path", () => {
  it("keeps naming the same file when the process changes directory", async () => {
    const directory = tempDir();
    const elsewhere = tempDir();
    const start = process.cwd();
    try {
      process.chdir(directory);
      const store = createFileStore("vault.json");
      const vault = createSeedVault(store);
      const { address } = await vault.save({ kind: "seed", seed: key(6).seed! }, PASSWORD);
      process.chdir(elsewhere);
      await expect(vault.has(address)).resolves.toBe(true);
      await expect(createSeedVault(createFileStore(join(directory, "vault.json"))).has(address)).resolves.toBe(true);
      await expect(createSeedVault(createFileStore(relative(elsewhere, join(directory, "vault.json")))).has(address)).resolves.toBe(true);
    } finally {
      process.chdir(start);
    }
  });
});

describe("vault signer", () => {
  const wallet = key(7);
  const complete = { TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 1000 } as const;

  it("refuses an unprepared transaction before it asks for the password", async () => {
    const vault = createSeedVault(createMemoryStore());
    const { address } = await vault.save({ kind: "seed", seed: wallet.seed! }, PASSWORD);
    let asked = 0;
    const signer = createVaultSigner(vault, address, () => {
      asked += 1;
      return PASSWORD;
    });
    for (const field of ["Fee", "Sequence", "LastLedgerSequence"] as const) {
      const { [field]: _omitted, ...rest } = complete;
      await expect(signer.signTransaction(untyped<PreparedTransaction>(rest))).rejects.toThrow(new RegExp(`no ${field}`, "u"));
    }
    expect(asked).toBe(0);
    await expect(signer.signTransaction(complete)).resolves.toMatchObject({ hash: expect.stringMatching(/^[0-9A-F]{64}$/u) as unknown });
    expect(asked).toBe(1);
  });

  it("takes plain objects made in another JavaScript context, and still refuses inherited fields", () => {
    const foreign = untyped<PreparedTransaction>(
      vm.runInNewContext('({ TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 1000, Memos: [{ Memo: { MemoData: "AB" } }] })'),
    );
    expect(Object.getPrototypeOf(foreign)).not.toBe(Object.prototype);
    expect(inspectTransaction(wallet.classicAddress, foreign)).toMatchObject({ Account: wallet.classicAddress, Memos: [{ Memo: { MemoData: "AB" } }] });
    expect(signTransaction(wallet, foreign).tx_blob).toBe(signTransaction(wallet, { ...complete, Memos: [{ Memo: { MemoData: "AB" } }] }).tx_blob);
    const parent = Object.assign(Object.create(null) as object, { SourceTag: 7 });
    const inherited = untyped<PreparedTransaction>(Object.assign(Object.create(parent) as object, complete));
    expect(() => inspectTransaction(wallet.classicAddress, inherited)).toThrow(/not plain JSON/u);
    const hidden = Object.create(null) as object;
    Object.defineProperty(hidden, "SourceTag", { enumerable: false, value: 7 });
    expect(() => inspectTransaction(wallet.classicAddress, untyped<PreparedTransaction>(Object.assign(Object.create(hidden) as object, complete)))).toThrow(
      /not plain JSON/u,
    );
    class Carrier {
      TransactionType = "AccountSet";
    }
    expect(() => inspectTransaction(wallet.classicAddress, untyped<PreparedTransaction>(Object.assign(new Carrier(), complete)))).toThrow(/not plain JSON/u);
  });
});

describe("indexeddb store", () => {
  it("reports a database upgraded by a newer application as such, and keeps its data", async () => {
    const factory = new IDBFactory();
    const vault = createSeedVault(createIndexedDbStore(() => factory));
    const { address } = await vault.save({ kind: "seed", seed: key(8).seed! }, PASSWORD);
    await new Promise<void>((resolve, reject) => {
      const upgrade = factory.open(SEED_VAULT_DB_NAME, 2);
      upgrade.onsuccess = () => {
        upgrade.result.close();
        resolve();
      };
      upgrade.onerror = () => reject(upgrade.error);
    });
    await expect(vault.listAddresses()).rejects.toMatchObject({ code: "unsupported-version" });
    await expect(createSeedVault(createIndexedDbStore(() => factory)).has(address)).rejects.toMatchObject({ code: "unsupported-version" });
    // A missing factory is the ordinary unavailable case.
    await expect(createIndexedDbStore(() => undefined).listAddresses()).rejects.toMatchObject({ code: "storage-unavailable" });
  });
});
