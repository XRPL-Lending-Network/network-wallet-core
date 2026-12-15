// Limits and format checks that the other suites reach only on their happy
// side. Only throwaway keys and passwords.
import { ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

import { parseSeedVaultBackup, serializeSeedVaultBackup } from "../src/backup.js";
import { encryptSeedVaultContainer, parseSeedVaultContainer, type SeedVaultContainer } from "../src/container.js";
import { createLocalWalletSecret, encodeLocalWalletSecret } from "../src/secret.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const wallet = Wallet.fromEntropy(new Uint8Array(16).fill(81), { algorithm: ECDSA.ed25519 });
const address = wallet.classicAddress;
const seedBytes = () => encodeLocalWalletSecret({ kind: "seed", seed: wallet.seed! });
const invalidContainer = expect.objectContaining({ code: "invalid-container" });
const text = (value: string) => new TextEncoder().encode(value);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("backup parser", () => {
  it("measures the limit in bytes, and checks version and shape", async () => {
    const container = await encryptSeedVaultContainer(address, seedBytes(), PASSWORD);
    const backup = serializeSeedVaultBackup(address, container);
    expect(parseSeedVaultBackup(backup).address).toBe(address);
    // 6,000 three-byte characters: under 16,384 UTF-16 units, over 16,384 bytes.
    const padded = backup.replace("{", `{"pad":"${"€".repeat(6_000)}",`);
    expect(padded.length).toBeLessThan(16_384);
    expect(() => parseSeedVaultBackup(padded)).toThrowError(invalidContainer);
    expect(() => parseSeedVaultBackup(backup.replace('"version": 1', '"version": 2'))).toThrowError(invalidContainer);
    for (const other of ["[]", "null", '"text"', "7", "{"]) expect(() => parseSeedVaultBackup(other)).toThrowError(invalidContainer);
  });
});

describe("container", () => {
  it("encrypt refuses out-of-range iterations and plaintext sizes", async () => {
    for (const iterations of [599_999, 10_000_001, 600_000.5, Number.NaN]) {
      await expect(encryptSeedVaultContainer(address, seedBytes(), PASSWORD, { iterations })).rejects.toMatchObject({ code: "invalid-container" });
    }
    await expect(encryptSeedVaultContainer(address, new Uint8Array(0), PASSWORD)).rejects.toMatchObject({ code: "invalid-container" });
    await expect(encryptSeedVaultContainer(address, new Uint8Array(4_097), PASSWORD)).rejects.toMatchObject({ code: "invalid-container" });
  });

  it("refuses non-canonical base64", async () => {
    const container = await encryptSeedVaultContainer(address, seedBytes(), PASSWORD);
    expect(parseSeedVaultContainer(container)).toEqual(container);
    // The last character before "==" carries four unused bits: flip one.
    const salt = container.salt;
    const bumped = `${salt.slice(0, -3)}${salt.at(-3) === "B" ? "C" : "B"}==`;
    expect(Buffer.from(bumped, "base64").equals(Buffer.from(salt, "base64")) || salt.at(-3) !== "A").toBe(true);
    for (const variant of [bumped, salt.replace(/==$/u, ""), salt.replace("+", "-").replace("/", "_") + " "]) {
      if (variant === salt) continue;
      expect(() => parseSeedVaultContainer({ ...container, salt: variant })).toThrowError(invalidContainer);
    }
    expect(() => parseSeedVaultContainer({ ...container, iterations: 10_000_001 })).toThrowError(invalidContainer);
  });

  it("fails as storage-unavailable without Web Crypto", async () => {
    const container = await encryptSeedVaultContainer(address, seedBytes(), PASSWORD);
    const vault = createSeedVault(createMemoryStore([{ address, container }]));
    vi.stubGlobal("crypto", { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) });
    await expect(vault.reveal(address, PASSWORD)).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(encryptSeedVaultContainer(address, seedBytes(), PASSWORD)).rejects.toMatchObject({ code: "storage-unavailable" });
  });
});

describe("decrypted payload", () => {
  const stored = async (plaintext: Uint8Array) => {
    const container: SeedVaultContainer = await encryptSeedVaultContainer(address, plaintext, PASSWORD);
    return createSeedVault(createMemoryStore([{ address, container }]));
  };

  it("refuses another version, a broken encoding and an empty seed", async () => {
    const payloads = [
      text(JSON.stringify({ v: 2, kind: "seed", seed: wallet.seed })),
      text(JSON.stringify({ kind: "seed", seed: wallet.seed })),
      text(JSON.stringify({ v: 1, kind: "seed", seed: "" })),
      text(JSON.stringify({ v: 1, kind: "hex", privateKey: "abc" })),
      text(JSON.stringify({ v: 1, kind: "mnemonic", words: "one two", passphrase: "" })),
      text(JSON.stringify([1])),
      Uint8Array.from([0x7b, 0xff, 0xfe, 0x7d]), // not UTF-8
    ];
    for (const payload of payloads) {
      await expect((await stored(payload)).reveal(address, PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    }
    await expect((await stored(seedBytes())).reveal(address, PASSWORD)).resolves.toBe(wallet.seed);
  });
});

describe("import input", () => {
  it("checks Secret Numbers rows and mnemonic lengths", async () => {
    const rows = ["000000", "000000", "000000", "000000", "000000", "000000", "000000", "000000"];
    await expect(createLocalWalletSecret({ type: "xaman", value: rows })).resolves.toMatchObject({ kind: "seed" });
    const bad = [rows.slice(0, 7), [...rows, "000000"], ["655360", ...rows.slice(1)], ["99999x", ...rows.slice(1)], ["00000", ...rows.slice(1)], ["000001", ...rows.slice(1)]];
    for (const value of bad) await expect(createLocalWalletSecret({ type: "xaman", value })).rejects.toMatchObject({ code: "invalid-secret" });
    const word = "abandon";
    for (const count of [0, 1, 11, 13, 23, 25]) {
      await expect(createLocalWalletSecret({ type: "mnemonic", value: Array.from({ length: count }, () => word) })).rejects.toMatchObject({
        code: "invalid-secret",
      });
    }
  });
});
