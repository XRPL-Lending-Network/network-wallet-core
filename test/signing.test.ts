// Only throwaway keys: the fixture key comes from public all-0x01 entropy.
import { readFileSync } from "node:fs";

import { ECDSA, Wallet } from "xrpl";
import { describe, expect, it } from "vitest";

import { createVaultSigner, signMessage, signTransaction, verifyMessage, type PreparedTransaction } from "../src/signing.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const FIXTURE_PASSWORD = "fixture password, not secret";
const FIXTURE_ADDRESS = "r3sNTMefq5gsRumMYsNznnX6yzzxVH6dTC";
const fixtureWallet = () => Wallet.fromEntropy(new Uint8Array(16).fill(1), { algorithm: ECDSA.ed25519 });

const accountSet = (account: string): PreparedTransaction => ({
  Account: account,
  Fee: "12",
  Sequence: 7,
  LastLedgerSequence: 100,
  TransactionType: "AccountSet",
});

describe("backup compatibility", () => {
  // Pinned file in the v1 backup format (the same format the Lending Network web app
  // exports). If this test breaks, existing backups stop opening.
  it("opens a pinned v1 backup and signs with the key it holds", async () => {
    const vault = createSeedVault(createMemoryStore());
    const text = readFileSync(new URL("./fixtures/backup-v1.json", import.meta.url), "utf8");
    await expect(vault.importBackup(text, FIXTURE_PASSWORD)).resolves.toEqual({ address: FIXTURE_ADDRESS });
    await expect(vault.reveal(FIXTURE_ADDRESS, FIXTURE_PASSWORD)).resolves.toBe(fixtureWallet().seed);
  });
});

describe("signTransaction", () => {
  it("signs a prepared transaction exactly like xrpl.js", () => {
    const wallet = fixtureWallet();
    const tx = accountSet(wallet.classicAddress);
    expect(signTransaction(wallet, tx)).toEqual(wallet.sign(tx as Parameters<typeof wallet.sign>[0]));
  });

  it("fills a missing Account with the signer's address", () => {
    const wallet = fixtureWallet();
    const { Account: _omit, ...rest } = accountSet(wallet.classicAddress);
    const signed = signTransaction(wallet, rest as PreparedTransaction);
    expect(signed.tx_blob).toBe(signTransaction(wallet, accountSet(wallet.classicAddress)).tx_blob);
  });

  it("refuses a transaction of another account", () => {
    expect(() => signTransaction(fixtureWallet(), accountSet("rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY"))).toThrow(/not for this account/u);
  });

  it("refuses an unprepared transaction instead of filling it from the network", () => {
    const wallet = fixtureWallet();
    const { Fee: _fee, ...noFee } = accountSet(wallet.classicAddress) as PreparedTransaction & { Fee: string };
    expect(() => signTransaction(wallet, noFee as PreparedTransaction)).toThrow(/no Fee/u);
    const { Sequence: _seq, ...noSequence } = accountSet(wallet.classicAddress) as PreparedTransaction & { Sequence: number };
    expect(() => signTransaction(wallet, noSequence as PreparedTransaction)).toThrow(/no Sequence/u);
  });
});

describe("messages", () => {
  it("signs and verifies, binding the key to the address", () => {
    const wallet = fixtureWallet();
    const signed = signMessage(wallet, "prove ownership: 42 ✓");
    expect(signed.signerAddress).toBe(wallet.classicAddress);
    expect(verifyMessage(signed)).toBe(true);
    expect(verifyMessage(signed, wallet.classicAddress)).toBe(true);
    expect(verifyMessage(signed, "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY")).toBe(false);
    expect(verifyMessage({ ...signed, message: "prove ownership: 43 ✓" })).toBe(false);
    expect(verifyMessage({ ...signed, signature: "00" })).toBe(false);
  });

  it("refuses messages that could be an XRPL signing payload (NUL) or are empty", () => {
    const wallet = fixtureWallet();
    // "STX\0" is the transaction signing prefix; every XRPL prefix ends in NUL.
    expect(() => signMessage(wallet, "STX\u0000payload")).toThrow(/NUL/u);
    expect(() => signMessage(wallet, "")).toThrow(/empty/u);
    const signed = signMessage(wallet, "STX payload");
    expect(verifyMessage({ ...signed, message: "STX\u0000payload" })).toBe(false);
  });

  it("works for secp256k1 keys too", () => {
    const wallet = Wallet.fromEntropy(new Uint8Array(16).fill(2), { algorithm: ECDSA.secp256k1 });
    expect(verifyMessage(signMessage(wallet, "hello"), wallet.classicAddress)).toBe(true);
  });
});

describe("createVaultSigner", () => {
  it("asks for the password on every signature and signs with the stored key", async () => {
    const vault = createSeedVault(createMemoryStore());
    const wallet = fixtureWallet();
    await vault.save({ kind: "seed", seed: wallet.seed! }, FIXTURE_PASSWORD);
    const asked: string[] = [];
    const signer = createVaultSigner(vault, wallet.classicAddress, (address) => {
      asked.push(address);
      return FIXTURE_PASSWORD;
    });
    const tx = accountSet(wallet.classicAddress);
    await expect(signer.signTransaction(tx)).resolves.toEqual(signTransaction(wallet, tx));
    const message = await signer.signMessage("hi");
    expect(verifyMessage(message, wallet.classicAddress)).toBe(true);
    expect(asked).toEqual([wallet.classicAddress, wallet.classicAddress]);
  });

  it("fails with decrypt-failed on a wrong password", async () => {
    const vault = createSeedVault(createMemoryStore());
    const wallet = fixtureWallet();
    await vault.save({ kind: "seed", seed: wallet.seed! }, FIXTURE_PASSWORD);
    const signer = createVaultSigner(vault, wallet.classicAddress, () => "wrong password");
    await expect(signer.signMessage("hi")).rejects.toMatchObject({ code: "decrypt-failed" });
  });
});
