// Hardening checks across the vault, signing and the file store. Only throwaway keys.
import { existsSync, mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { secp256k1 } from "@noble/curves/secp256k1";
import { deriveAddress } from "ripple-keypairs";
import { classicAddressToXAddress, ECDSA, Wallet } from "xrpl";
import { describe, expect, it } from "vitest";

import { base64ToBytes } from "../src/base64.js";
import { createLocalWalletSecret, deriveLocalWallet, formatLocalWalletSecret } from "../src/secret.js";
import { signMessage, signTransaction, verifyMessage, type PreparedTransaction } from "../src/signing.js";
import { createFileStore } from "../src/stores/file.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const wallet = () => Wallet.fromEntropy(new Uint8Array(16).fill(3), { algorithm: ECDSA.ed25519 });
const prepared = (account: string, extra: Record<string, unknown> = {}): PreparedTransaction =>
  ({ Account: account, Fee: "12", Sequence: 1, LastLedgerSequence: 99, TransactionType: "AccountSet", ...extra }) as PreparedTransaction;
// Any valid container works for store-level tests; the store never decrypts.
const fixtureContainer = JSON.parse(readFileSync(new URL("./fixtures/backup-v1.json", import.meta.url), "utf8")).container;
const tempPath = () => join(mkdtempSync(join(tmpdir(), "network-wallet-core-")), "vault.json");

describe("new passwords", () => {
  it("refuses a short password on save and change, unless explicitly allowed", async () => {
    const vault = createSeedVault(createMemoryStore());
    const seed = wallet().seed!;
    await expect(vault.save({ kind: "seed", seed }, "")).rejects.toMatchObject({ code: "weak-password" });
    await expect(vault.save({ kind: "seed", seed }, "short")).rejects.toMatchObject({ code: "weak-password" });
    const { address } = await vault.save({ kind: "seed", seed }, PASSWORD);
    await expect(vault.changePassword(address, PASSWORD, "1234567")).rejects.toMatchObject({ code: "weak-password" });
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(seed);
    await expect(vault.changePassword(address, PASSWORD, "pin", { allowWeakPassword: true })).resolves.toMatchObject({ address });
  });
});

describe("hex private keys", () => {
  it("treats a bare 64-character key starting with ED as secp256k1", async () => {
    const raw = `ED${"11".repeat(31)}`;
    const expected = deriveAddress(Buffer.from(secp256k1.getPublicKey(Buffer.from(raw, "hex"), true)).toString("hex").toUpperCase());
    const secret = await createLocalWalletSecret({ type: "hex", value: raw });
    expect((await deriveLocalWallet(secret)).classicAddress).toBe(expected);
  });
});

describe("reveal", () => {
  it("includes a BIP-39 passphrase, without which the words restore another address", () => {
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ");
    expect(formatLocalWalletSecret({ kind: "mnemonic", passphrase: "", words })).toBe(words.join(" "));
    expect(formatLocalWalletSecret({ kind: "mnemonic", passphrase: "extra", words })).toBe(`${words.join(" ")}\npassphrase: "extra"`);
    // Quoted, so spaces and line breaks in a passphrase are visible.
    expect(formatLocalWalletSecret({ kind: "mnemonic", passphrase: " x \ny", words })).toBe(`${words.join(" ")}\npassphrase: " x \\ny"`);
  });
});

describe("base64", () => {
  it("accepts only the canonical spelling", () => {
    expect(base64ToBytes("Ow==")).toEqual(new Uint8Array([0x3b]));
    expect(base64ToBytes("Ox==")).toBeNull();
  });
});

describe("transaction checks", () => {
  it("requires LastLedgerSequence", () => {
    const w = wallet();
    const { LastLedgerSequence: _drop, ...rest } = prepared(w.classicAddress) as PreparedTransaction & { LastLedgerSequence: number };
    expect(() => signTransaction(w, rest as PreparedTransaction)).toThrow(/no LastLedgerSequence/u);
  });

  it("caps the Fee at 1 XRP by default, with an explicit override", () => {
    const w = wallet();
    expect(() => signTransaction(w, prepared(w.classicAddress, { Fee: "1000000" }))).not.toThrow();
    expect(() => signTransaction(w, prepared(w.classicAddress, { Fee: "1000001" }))).toThrow(/exceeds/u);
    expect(() => signTransaction(w, prepared(w.classicAddress, { Fee: "5000000" }), { maxFeeDrops: 5_000_000 })).not.toThrow();
    expect(() => signTransaction(w, prepared(w.classicAddress, { Fee: "12.5" }))).toThrow(/whole number/u);
  });

  it("accepts the signer's own X-address as Account", () => {
    const w = wallet();
    const xAddress = classicAddressToXAddress(w.classicAddress, false, false);
    expect(() => signTransaction(w, prepared(xAddress))).not.toThrow();
  });
});

describe("message verification", () => {
  it("rejects a result whose signerAddress is not the key's address", () => {
    const signed = signMessage(wallet(), "hello");
    expect(verifyMessage(signed)).toBe(true);
    expect(verifyMessage({ ...signed, signerAddress: "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY" })).toBe(false);
  });
});

describe("file store across processes", () => {
  it("keeps both records when two independent stores write the same file at once", async () => {
    const path = tempPath();
    // Two store instances have separate in-process queues, like two processes.
    const first = createSeedVault(createFileStore(path));
    const second = createSeedVault(createFileStore(path));
    const a = Wallet.fromEntropy(new Uint8Array(16).fill(4), { algorithm: ECDSA.ed25519 });
    const b = Wallet.fromEntropy(new Uint8Array(16).fill(5), { algorithm: ECDSA.ed25519 });
    await Promise.all([
      first.save({ kind: "seed", seed: a.seed! }, PASSWORD),
      second.save({ kind: "seed", seed: b.seed! }, PASSWORD),
    ]);
    const addresses = await createFileStore(path).listAddresses();
    expect(addresses).toEqual([a.classicAddress, b.classicAddress].sort());
  });

  it("clears a stale lock left by a crashed writer", async () => {
    const path = tempPath();
    writeFileSync(`${path}.lock`, "12345\n");
    const old = new Date(Date.now() - 60_000);
    utimesSync(`${path}.lock`, old, old);
    // A write needs the lock: it has to break the stale one, then leaves none behind.
    const vault = createSeedVault(createFileStore(path));
    const { address } = await vault.save({ kind: "seed", seed: wallet().seed! }, PASSWORD);
    await expect(createFileStore(path).listAddresses()).resolves.toEqual([address]);
    expect(existsSync(`${path}.lock`)).toBe(false);
  });
});

describe("signing and key handling", () => {
  it("treats null Sequence/LastLedgerSequence as missing and refuses non-integers", () => {
    const w = wallet();
    expect(() => signTransaction(w, prepared(w.classicAddress, { LastLedgerSequence: null }))).toThrow(/no LastLedgerSequence/u);
    expect(() => signTransaction(w, prepared(w.classicAddress, { Sequence: null }))).toThrow(/no Sequence/u);
    expect(() => signTransaction(w, prepared(w.classicAddress, { LastLedgerSequence: 1.5 }))).toThrow(/not a valid ledger index/u);
    expect(() => signTransaction(w, prepared(w.classicAddress, { LastLedgerSequence: 2 ** 32 }))).toThrow(/not a valid ledger index/u);
  });

  it("refuses at save time a secret that could not be read back", async () => {
    const vault = createSeedVault(createMemoryStore());
    const lowercaseEd = `ed${"22".repeat(32)}`;
    await expect(vault.save({ kind: "hex", privateKey: lowercaseEd }, PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(vault.save({ kind: "hex", privateKey: `${"1Z".repeat(32)}` }, PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ");
    const noPassphrase = { kind: "mnemonic", words } as unknown as Parameters<typeof vault.save>[0];
    await expect(vault.save(noPassphrase, PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    expect(await vault.listAddresses()).toEqual([]);
  });

  it("does not encrypt extra properties of the secret object", async () => {
    const vault = createSeedVault(createMemoryStore());
    const seed = wallet().seed!;
    const withExtra = { kind: "seed", seed, note: "x".repeat(10), v: 99 } as unknown as Parameters<typeof vault.save>[0];
    const { address } = await vault.save(withExtra, PASSWORD);
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(seed);
  });

  it("refuses messages with lone surrogates", () => {
    expect(() => signMessage(wallet(), "a\uD800b")).toThrow();
    expect(verifyMessage({ ...signMessage(wallet(), "a\uFFFDb"), message: "a\uD800b" })).toBe(false);
    expect(verifyMessage(signMessage(wallet(), "emoji \u{1F600} ok"))).toBe(true);
  });
});

describe("file store stale locks", () => {
  it("never reports success for a record that is then lost, even when a stale lock is broken", async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const path = tempPath();
      writeFileSync(`${path}.lock`, "dead-holder");
      const old = new Date(Date.now() - 60_000);
      utimesSync(`${path}.lock`, old, old);
      // Independent store instances behave like separate processes (own queues).
      const writers = Array.from({ length: 8 }, (_, index) => {
        const w = Wallet.fromEntropy(new Uint8Array(16).fill(10 + index + trial * 8), { algorithm: ECDSA.ed25519 });
        return createFileStore(path)
          .add({ address: w.classicAddress, container: fixtureContainer })
          .then(() => w.classicAddress, (error: { code?: string }) => {
            expect(error.code).toBe("conflict");
            return null;
          });
      });
      const succeeded = (await Promise.all(writers)).filter((address): address is string => address !== null);
      const stored = await createFileStore(path).listAddresses();
      for (const address of succeeded) expect(stored).toContain(address);
      expect(succeeded.length).toBeGreaterThan(0);
    }
  }, 120_000);

  it("reports not-found when removing an address that is not stored", async () => {
    await expect(createSeedVault(createFileStore(tempPath())).remove("rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY")).rejects.toMatchObject({
      code: "not-found",
    });
  });

  it("reads a vault file saved with a UTF-8 BOM", async () => {
    const path = tempPath();
    writeFileSync(path, `\uFEFF${JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: {} })}`);
    await expect(createFileStore(path).listAddresses()).resolves.toEqual([]);
  });

  it("refuses a path that is not a regular file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "network-wallet-core-"));
    await expect(createFileStore(dir).listAddresses()).rejects.toMatchObject({ code: "storage-unavailable" });
  });
});
