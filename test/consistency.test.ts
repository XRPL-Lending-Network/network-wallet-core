// One reading of the input: what is checked is what is signed, inspection
// and signing agree, and wrong-shaped arguments fail with a fixed error.
// Only throwaway keys.

import vm from "node:vm";

import * as bip39 from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { decode, ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

import { encryptSeedVaultContainer } from "../src/container.js";
import {
  createLocalWalletSecret,
  forgetLocalWalletSecret,
  formatLocalWalletSecret,
  type LocalWalletImportInput,
  type LocalWalletSecret,
} from "../src/secret.js";
import {
  createVaultSigner,
  inspectTransaction,
  signMessage,
  signTransaction,
  verifyMessage,
  type PreparedTransaction,
} from "../src/signing.js";
import type { SeedVaultStore } from "../src/store.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault, type SeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const DESTINATION = "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY";
const OTHER = "rBLeaZtvvKUZaAfENovzKonsz6AHV5CDiR";
const key = (fill: number, algorithm = ECDSA.ed25519) => Wallet.fromEntropy(new Uint8Array(16).fill(fill), { algorithm });
const untyped = <T>(value: unknown) => value as T;
const wallet = key(21);
const payment = () => ({
  TransactionType: "Payment" as const,
  Account: wallet.classicAddress,
  Destination: DESTINATION,
  Amount: "1000000",
  Fee: "12",
  Sequence: 1,
  LastLedgerSequence: 1000,
});
const accountSet = { TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 1000 } as const;
const stored = async () => {
  const vault = createSeedVault(createMemoryStore());
  const { address } = await vault.save({ kind: "seed", seed: wallet.seed! }, PASSWORD);
  return { address, vault };
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("vault signer and the password prompt", () => {
  it("signs the transaction it was given, whatever happens to the object while the password is typed", async () => {
    const { address, vault } = await stored();
    const transaction = payment();
    const options = { maxFeeDrops: "1000000" };
    const expected = signTransaction(wallet, payment()).tx_blob;
    const signer = createVaultSigner(vault, address, () => {
      Object.assign(transaction, { Destination: OTHER, Amount: "99000000", Fee: "5000000" });
      options.maxFeeDrops = "9000000";
      return PASSWORD;
    });
    const signed = await signer.signTransaction(transaction, options);
    expect(signed.tx_blob).toBe(expected);
    expect(decode(signed.tx_blob)).toMatchObject({ Destination: DESTINATION, Amount: "1000000", Fee: "12" });
  });

  it("keeps a nested change out too, and applies the fee limit given at the call", async () => {
    const { address, vault } = await stored();
    const memos = [{ Memo: { MemoData: "AA" } }];
    const signer = createVaultSigner(vault, address, () => {
      memos[0]!.Memo.MemoData = "BB";
      memos.push({ Memo: { MemoData: "CC" } });
      return PASSWORD;
    });
    const signed = await signer.signTransaction({ ...accountSet, Memos: memos });
    expect(decode(signed.tx_blob).Memos).toEqual([{ Memo: { MemoData: "AA" } }]);

    const options = { maxFeeDrops: 10 };
    let asked = 0;
    const capped = createVaultSigner(vault, address, () => {
      asked += 1;
      options.maxFeeDrops = 1_000_000;
      return PASSWORD;
    });
    await expect(capped.signTransaction(accountSet, options)).rejects.toThrow(/exceeds the fee limit/u);
    expect(asked).toBe(0);
  });

  it("checks a message before it asks for the password", async () => {
    const { address, vault } = await stored();
    let asked = 0;
    const signer = createVaultSigner(vault, address, () => {
      asked += 1;
      return PASSWORD;
    });
    for (const message of ["", "a\u0000b", "x\ud800y", untyped<string>(5)]) {
      await expect(signer.signMessage(message)).rejects.toThrow(/The message is not text/u);
    }
    expect(asked).toBe(0);
    await expect(signer.signMessage("hello")).resolves.toMatchObject({ message: "hello", signerAddress: address });
    expect(asked).toBe(1);
  });

  it("refuses a vault, an address or a password provider of the wrong kind when it is made", async () => {
    const { address, vault } = await stored();
    expect(() => createVaultSigner(untyped<SeedVault>(null), address, () => PASSWORD)).toThrow("The vault is not a vault.");
    expect(() => createVaultSigner(untyped<SeedVault>({}), address, () => PASSWORD)).toThrow("The vault is not a vault.");
    expect(() => createVaultSigner(vault, "not an address", () => PASSWORD)).toThrow("The address is not a classic XRPL address.");
    expect(() => createVaultSigner(vault, address, untyped<() => string>(null))).toThrow("The password provider is not a function.");
  });
});

describe("arrays are plain data too", () => {
  const withMemos = (memos: unknown) => untyped<PreparedTransaction>({ ...accountSet, Memos: memos });

  it("refuses an array element that is a getter", () => {
    const memos: unknown[] = [];
    let reads = 0;
    Object.defineProperty(memos, 0, { enumerable: true, get: () => ({ Memo: { MemoData: (reads += 1) === 1 ? "AA" : "BB" } }) });
    expect(() => inspectTransaction(wallet.classicAddress, withMemos(memos))).toThrow(/not plain JSON/u);
    expect(() => signTransaction(wallet, withMemos(memos))).toThrow(/not plain JSON/u);
    expect(reads).toBe(0);
  });

  it("refuses an instance of a class that extends Array, and an array with a property of its own", () => {
    class Shown extends Array<unknown> {
      *[Symbol.iterator](): ArrayIterator<unknown> {
        yield { Memo: { MemoData: "EE" } };
      }
    }
    const shown = new Shown();
    shown.push({ Memo: { MemoData: "AA" } });
    expect(JSON.stringify(shown)).toBe('[{"Memo":{"MemoData":"AA"}}]');
    expect(() => signTransaction(wallet, withMemos(shown))).toThrow(/not plain JSON/u);
    const tagged = Object.assign([{ Memo: { MemoData: "AA" } }], { note: 1 });
    expect(() => signTransaction(wallet, withMemos(tagged))).toThrow(/not plain JSON/u);
    const hidden: unknown[] = [{ Memo: { MemoData: "AA" } }];
    Object.defineProperty(hidden, "extra", { enumerable: false, value: 1 });
    expect(() => signTransaction(wallet, withMemos(hidden))).toThrow(/not plain JSON/u);
  });

  it("reads an array by its indexes, never through an iterator", () => {
    const memos = [{ Memo: { MemoData: "AA" } }];
    Object.defineProperty(memos, Symbol.iterator, { enumerable: false, value: () => [{ Memo: { MemoData: "EE" } }].values() });
    // An own iterator is a property of its own, so the array is not plain.
    expect(() => signTransaction(wallet, withMemos(memos))).toThrow(/not plain JSON/u);
    const foreign = vm.runInNewContext(
      'Array.prototype[Symbol.iterator] = function* () { yield { Memo: { MemoData: "EE" } }; }; [{ Memo: { MemoData: "AA" } }]',
    ) as unknown;
    expect(decode(signTransaction(wallet, withMemos(foreign)).tx_blob).Memos).toEqual([{ Memo: { MemoData: "AA" } }]);
  });

  it("refuses holes and a length that does not match the elements", () => {
    const holes = [{ Memo: { MemoData: "AA" } }];
    holes.length = 3;
    expect(() => signTransaction(wallet, withMemos(holes))).toThrow(/not plain JSON/u);
    const sparse: unknown[] = [];
    sparse.length = 0xffff_ffff;
    const started = Date.now();
    expect(() => signTransaction(wallet, withMemos(sparse))).toThrow(/not plain JSON/u);
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("still takes ordinary arrays, nested and from another context", () => {
    const paths = [[{ account: OTHER }], [{ currency: "USD", issuer: OTHER }]];
    const tx = { ...payment(), Amount: { currency: "USD", issuer: OTHER, value: "1" }, SendMax: "10", Paths: paths };
    expect(decode(signTransaction(wallet, tx).tx_blob).Paths).toHaveLength(2);
    const foreign = vm.runInNewContext('[{ Memo: { MemoData: "AB" } }]') as unknown;
    expect(decode(signTransaction(wallet, withMemos(foreign)).tx_blob).Memos).toEqual([{ Memo: { MemoData: "AB" } }]);
  });
});

describe("inspection and signing agree", () => {
  const both = (transaction: unknown) => {
    const outcome = (run: () => unknown) => {
      try {
        run();
        return "accepted";
      } catch (error) {
        return (error as Error).message;
      }
    };
    return [
      outcome(() => inspectTransaction(wallet.classicAddress, untyped<PreparedTransaction>(transaction))),
      outcome(() => signTransaction(wallet, untyped<PreparedTransaction>(transaction))),
    ];
  };

  it("refuses the inner batch flag in both, by name, before any password", async () => {
    for (const Flags of [0x4000_0000, 0x4000_0000 + 0x0002_0000, 0xffff_ffff, 0xc000_0000]) {
      const [inspected, signed] = both({ ...payment(), Flags });
      expect(inspected).toMatch(/inner batch flag/u);
      expect(signed).toBe(inspected);
    }
    for (const Flags of [0, 0x8000_0000, 0x0002_0000, 0x3fff_ffff]) {
      const [inspected, signed] = both({ ...accountSet, Flags });
      expect(signed).toBe(inspected);
      expect(inspected).not.toMatch(/inner batch flag/u);
    }
    const { address, vault } = await stored();
    let asked = 0;
    const signer = createVaultSigner(vault, address, () => {
      asked += 1;
      return PASSWORD;
    });
    await expect(signer.signTransaction({ ...payment(), Flags: 0x4000_0000 })).rejects.toThrow(/inner batch flag/u);
    expect(asked).toBe(0);
  });

  it("still signs a Batch whose inner transactions carry the flag", () => {
    const inner = (Sequence: number) => ({
      RawTransaction: { TransactionType: "Payment", Account: wallet.classicAddress, Destination: DESTINATION, Amount: "1", Fee: "0", SigningPubKey: "", Sequence, Flags: 0x4000_0000 },
    });
    const batch = { TransactionType: "Batch", Account: wallet.classicAddress, Fee: "100", Sequence: 1, LastLedgerSequence: 1000, Flags: 0x0001_0000, RawTransactions: [inner(2), inner(3)] };
    expect(both(batch)).toEqual(["accepted", "accepted"]);
  });

  it("gives one answer for a whole amount written with a decimal point", () => {
    const mpt = { mpt_issuance_id: "0000002AB2B32D8BEAC12C9F7887F0449C87C710C6960A6C", value: "10.0" };
    const [inspected, signed] = both({ ...payment(), Amount: mpt });
    expect(inspected).toMatch(/not valid for the XRPL encoding/u);
    expect(signed).toBe(inspected);
    expect(both({ ...payment(), Amount: { ...mpt, value: "10" } })).toEqual(["accepted", "accepted"]);
    // An issued-currency amount may carry the point: the encoding has decimals there.
    expect(both({ ...payment(), Amount: { currency: "USD", issuer: OTHER, value: "10.0" } })).toEqual(["accepted", "accepted"]);
  });

  it("returns from inspection exactly what the signed blob decodes to, without the signature", () => {
    const transactions = [
      payment(),
      { ...payment(), Amount: { currency: "USD", issuer: OTHER, value: "10.50" }, DestinationTag: 7, Memos: [{ Memo: { MemoData: "ab" } }] },
      { ...accountSet, Account: wallet.classicAddress, Domain: "6578616d706c652e636f6d", Flags: 0x8000_0000 },
    ];
    for (const transaction of transactions) {
      const { SigningPubKey, TxnSignature, ...body } = decode(signTransaction(wallet, transaction).tx_blob);
      expect(SigningPubKey).toBe(wallet.publicKey);
      expect(typeof TxnSignature).toBe("string");
      expect(inspectTransaction(wallet.classicAddress, transaction)).toEqual(body);
    }
  });
});

describe("values with two spellings of the same bytes", () => {
  it("signs an all-zero EmailHash, which clears it", () => {
    const zeros = signTransaction(wallet, { ...accountSet, EmailHash: "0".repeat(32) });
    expect(zeros.tx_blob).toBe(signTransaction(wallet, { ...accountSet, EmailHash: "" }).tx_blob);
    // Only the full 16 bytes: a shorter or longer run of zeros is no hash at all.
    for (const EmailHash of ["0".repeat(30), "0".repeat(34)]) {
      expect(() => signTransaction(wallet, { ...accountSet, EmailHash })).toThrow();
    }
    const one = `${"0".repeat(31)}1`;
    expect(decode(signTransaction(wallet, { ...accountSet, EmailHash: one }).tx_blob).EmailHash).toBe(one);
    expect(() => signTransaction(wallet, { ...accountSet, Domain: "0".repeat(32), EmailHash: "" })).not.toThrow();
    expect(decode(signTransaction(wallet, { ...accountSet, Domain: "0".repeat(32) }).tx_blob).Domain).toBe("0".repeat(32));
  });

  it("signs a three-character currency given in its 160-bit form, and only that", () => {
    const trust = (currency: string) => ({
      TransactionType: "TrustSet" as const,
      Fee: "12",
      Sequence: 1,
      LastLedgerSequence: 1000,
      LimitAmount: { currency, issuer: OTHER, value: "1" },
    });
    const hex = (code: string) => `${"0".repeat(24)}${Buffer.from(code, "ascii").toString("hex").toUpperCase()}${"0".repeat(10)}`;
    expect(signTransaction(wallet, trust(hex("USD"))).tx_blob).toBe(signTransaction(wallet, trust("USD")).tx_blob);
    expect(signTransaction(wallet, trust(hex("USD").toLowerCase())).tx_blob).toBe(signTransaction(wallet, trust("USD")).tx_blob);
    // A different code, or a non-standard currency, is never taken for the standard one.
    const custom = `01${"0".repeat(22)}555344${"0".repeat(10)}`;
    expect(decode(signTransaction(wallet, trust(custom)).tx_blob).LimitAmount).toMatchObject({ currency: custom });
    expect(decode(signTransaction(wallet, trust(hex("USD"))).tx_blob).LimitAmount).toMatchObject({ currency: "USD" });
    expect(() => signTransaction(wallet, trust("0".repeat(40)))).toThrow();
  });
});

describe("message verification reads its input once", () => {
  it("verifies the text it checked", () => {
    const signed = signMessage(wallet, "pay bob 1 XRP");
    let reads = 0;
    const live = {
      publicKey: signed.publicKey,
      signature: signed.signature,
      signerAddress: signed.signerAddress,
      get message() {
        reads += 1;
        return reads === 1 ? "pay mallory 1000 XRP" : "pay bob 1 XRP";
      },
    };
    expect(verifyMessage(live)).toBe(false);
    expect(reads).toBe(1);
    expect(verifyMessage(signed)).toBe(true);
  });
});

describe("only the master key of the wallet's own address signs", () => {
  it("refuses a regular-key wallet for transactions and messages", () => {
    const regular = key(22);
    const asRegular = new Wallet(regular.publicKey, regular.privateKey, { masterAddress: wallet.classicAddress });
    expect(asRegular.classicAddress).toBe(wallet.classicAddress);
    expect(() => signTransaction(asRegular, payment())).toThrow(/not the master key of its address/u);
    expect(() => signMessage(asRegular, "hello")).toThrow(/not the master key of its address/u);
    for (const algorithm of [ECDSA.ed25519, ECDSA.secp256k1]) {
      const own = key(23, algorithm);
      expect(verifyMessage(signMessage(own, "hello"))).toBe(true);
      expect(signTransaction(own, { ...accountSet }).tx_blob).toMatch(/^[0-9A-F]+$/u);
    }
  });

  it("refuses an object that is not a wallet", () => {
    for (const fake of [null, {}, { classicAddress: wallet.classicAddress }, { classicAddress: wallet.classicAddress, privateKey: wallet.privateKey, publicKey: "zz" }]) {
      expect(() => signTransaction(untyped<Wallet>(fake), payment())).toThrow("The wallet is not a wallet.");
      expect(() => signMessage(untyped<Wallet>(fake), "hello")).toThrow("The wallet is not a wallet.");
    }
  });
});

describe("a console that cannot be changed", () => {
  it("does not stop signing", () => {
    const descriptor = Object.getOwnPropertyDescriptor(console, "warn")!;
    Object.defineProperty(console, "warn", { configurable: true, enumerable: descriptor.enumerable, value: descriptor.value as unknown, writable: false });
    try {
      expect(() => {
        console.warn = () => undefined;
      }).toThrow(TypeError);
      expect(signTransaction(wallet, payment()).tx_blob).toBe(wallet.sign(payment()).tx_blob);
      expect(inspectTransaction(wallet.classicAddress, payment())).toMatchObject({ Destination: DESTINATION });
    } finally {
      Object.defineProperty(console, "warn", descriptor);
    }
    expect(signTransaction(wallet, payment()).tx_blob).toBe(wallet.sign(payment()).tx_blob);
  });

  it("can require warning suppression before asking for the password", async () => {
    const { address, vault } = await stored();
    const getPassword = vi.fn(() => PASSWORD);
    const signer = createVaultSigner(vault, address, getPassword);
    const warnings = vi.fn();
    const descriptor = Object.getOwnPropertyDescriptor(console, "warn")!;
    const options = { requireSilentWarnings: true };
    Object.defineProperty(console, "warn", { ...descriptor, value: warnings, writable: false });
    try {
      expect(() => inspectTransaction(address, payment(), options)).toThrow(/Cannot suppress xrpl.js warnings/u);
      expect(() => signTransaction(wallet, payment(), options)).toThrow(/Cannot suppress xrpl.js warnings/u);
      await expect(signer.signTransaction(payment(), options)).rejects.toThrow(/Cannot suppress xrpl.js warnings/u);
      expect(getPassword).not.toHaveBeenCalled();
      expect(warnings).not.toHaveBeenCalled();
    } finally {
      Object.defineProperty(console, "warn", descriptor);
    }
    await expect(signer.signTransaction(payment(), options)).resolves.toMatchObject({ tx_blob: wallet.sign(payment()).tx_blob });
  });

  it("keeps the warning requirement through the password callback", async () => {
    const { address, vault } = await stored();
    const descriptor = Object.getOwnPropertyDescriptor(console, "warn")!;
    const options = { requireSilentWarnings: true };
    const signer = createVaultSigner(vault, address, () => {
      options.requireSilentWarnings = false;
      Object.defineProperty(console, "warn", { ...descriptor, writable: false });
      return PASSWORD;
    });
    try {
      await expect(signer.signTransaction(payment(), options)).rejects.toThrow(/Cannot suppress xrpl.js warnings/u);
    } finally {
      Object.defineProperty(console, "warn", descriptor);
    }
  });
});

describe("secrets of an incomplete shape", () => {
  it("refuses Secret Numbers with missing rows", async () => {
    const full = ["554872", "394230", "209376", "323698", "140250", "387423", "652803", "258676"];
    const input = (value: unknown) => untyped<LocalWalletImportInput>({ type: "xaman", value });
    const whole = await createLocalWalletSecret(input(full));
    expect(whole).toMatchObject({ kind: "seed" });
    const partial = new Array<string>(8);
    partial[0] = full[0]!;
    partial[1] = full[1]!;
    for (const value of [new Array<string>(8), partial, [...full.slice(0, 7), undefined]]) {
      await expect(createLocalWalletSecret(input(value))).rejects.toMatchObject({ code: "invalid-secret" });
    }
  });

  it("refuses text that is not a seed when the secret is made", async () => {
    for (const value of ["garbage", "snoPBrXtMeMyMHUVTgbuqAfg1SUTc", "sEdTM1uX8pu2do5XvTnutH6HsouMaM", "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY"]) {
      await expect(createLocalWalletSecret({ type: "seed", value })).rejects.toMatchObject({ code: "invalid-secret" });
    }
    await expect(createLocalWalletSecret({ type: "seed", value: " snoPBrXtMeMyMHUVTgbuqAfg1SUTb " })).resolves.toEqual({
      kind: "seed",
      seed: "snoPBrXtMeMyMHUVTgbuqAfg1SUTb",
    });
  });

  it("takes a missing passphrase as none, and nothing else in its place", async () => {
    const words = bip39.generateMnemonic(wordlist, 128).split(" ");
    const input = (passphrase: unknown) => untyped<LocalWalletImportInput>({ type: "mnemonic", value: words, passphrase });
    await expect(createLocalWalletSecret(input(undefined))).resolves.toMatchObject({ passphrase: "" });
    for (const passphrase of [null, 0, false, ["a"], "x\ud800y", "x\udfffy"]) {
      await expect(createLocalWalletSecret(input(passphrase))).rejects.toMatchObject({ code: "invalid-secret" });
    }
    await expect(createLocalWalletSecret(input("x\u{1F600}y"))).resolves.toMatchObject({ passphrase: "x\u{1F600}y" });
  });

  it("formats and forgets without a raw TypeError", () => {
    for (const secret of [null, undefined, 5, { kind: "mnemonic" }, { kind: "mnemonic", words: ["a"], passphrase: 1 }, { kind: "seed" }, { kind: "hex" }, { kind: "other" }]) {
      expect(() => formatLocalWalletSecret(untyped<LocalWalletSecret>(secret))).toThrowError(expect.objectContaining({ code: "invalid-secret" }));
      expect(() => forgetLocalWalletSecret(untyped<LocalWalletSecret>(secret))).not.toThrow();
    }
  });
});

describe("a vault needs a store", () => {
  it("refuses something that is not a store when the vault is made", () => {
    const whole = createMemoryStore();
    for (const store of [null, undefined, 5, {}, { ...whole, remove: undefined }, { ...whole, listAddresses: "no" }]) {
      expect(() => createSeedVault(untyped<SeedVaultStore>(store))).toThrowError(expect.objectContaining({ code: "storage-unavailable" }));
    }
    expect(() => createSeedVault({ ...whole })).not.toThrow();
  });
});

describe("passwords that other text would open", () => {
  it("refuses a NUL character in a new password", async () => {
    const vault = createSeedVault(createMemoryStore());
    const secret = () => ({ kind: "seed" as const, seed: wallet.seed! });
    for (const password of ["\u0000".repeat(8), "hunter2\u0000", "correct\u0000horse battery", `${PASSWORD}\u0000`]) {
      await expect(vault.save(secret(), password)).rejects.toMatchObject({ code: "weak-password" });
      await expect(vault.save(secret(), password, { allowWeakPassword: true })).rejects.toMatchObject({ code: "weak-password" });
      await expect(encryptSeedVaultContainer(wallet.classicAddress, new Uint8Array([1]), password)).rejects.toMatchObject({ code: "weak-password" });
    }
    const { address } = await vault.save(secret(), PASSWORD);
    await expect(vault.changePassword(address, PASSWORD, `${PASSWORD}\u0000`)).rejects.toMatchObject({ code: "weak-password" });
    // Refused before the current password is tried.
    await expect(vault.changePassword(address, "not the password", `${PASSWORD}\u0000`)).rejects.toMatchObject({ code: "weak-password" });
    await expect(encryptSeedVaultContainer(wallet.classicAddress, new Uint8Array([1]), "x\ud800yzzzzzzz")).rejects.toMatchObject({ code: "weak-password" });
    // Unlocking is unchanged: a record made elsewhere under such a password still opens.
    await expect(vault.withWallet(address, `${PASSWORD}\u0000`, () => true)).resolves.toBe(true);
  });
});
