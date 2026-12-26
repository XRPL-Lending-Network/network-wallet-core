// The API as an untyped caller reaches it (plain JavaScript, parsed JSON):
// wrong types must fail closed, and what is signed must be what was given.
// Only throwaway keys and passwords.
import { existsSync, lutimesSync, mkdirSync, mkdtempSync, readdirSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { HDKey } from "@scure/bip32";
import { IDBFactory, IDBKeyRange } from "fake-indexeddb";
import { classicAddressToXAddress, decode, ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

import { parseSeedVaultBackup, seedVaultBackupFileName, serializeSeedVaultBackup } from "../src/backup.js";
import { decryptSeedVaultContainer, encryptSeedVaultContainer, parseSeedVaultContainer } from "../src/container.js";
import {
  createLocalWalletSecret,
  deriveLocalWallet,
  encodeLocalWalletSecret,
  generateLocalWalletSecret,
  type LocalWalletImportInput,
  type LocalWalletSecret,
} from "../src/secret.js";
import { inspectTransaction, signMessage, signTransaction, verifyMessage, type PreparedTransaction } from "../src/signing.js";
import type { SeedVaultStore } from "../src/store.js";
import { createFileStore } from "../src/stores/file.js";
import { createIndexedDbStore } from "../src/stores/indexeddb.js";
import { createMemoryStore } from "../src/stores/memory.js";
import { createSeedVault } from "../src/vault.js";

const PASSWORD = "correct horse battery staple";
const key = (fill = 71) => Wallet.fromEntropy(new Uint8Array(16).fill(fill), { algorithm: ECDSA.ed25519 });
const tempDir = () => mkdtempSync(join(tmpdir(), "network-wallet-core-"));
const untyped = <T>(value: unknown) => value as T;
const DESTINATION = "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("passwords and addresses of the wrong type", () => {
  const notPasswords: unknown[] = [undefined, null, "", { length: 8 }, ["a", "b", "c", "d", "e", "f", "g", "h"], Promise.resolve(PASSWORD), 12345678];

  it("save and changePassword never encrypt under a non-string or empty password", async () => {
    for (const allowWeakPassword of [false, true]) {
      for (const password of notPasswords) {
        const vault = createSeedVault(createMemoryStore());
        await expect(
          vault.save({ kind: "seed", seed: key().seed! }, untyped<string>(password), { allowWeakPassword }),
        ).rejects.toMatchObject({ code: "weak-password" });
        expect(await vault.listAddresses()).toEqual([]);
      }
    }
    const vault = createSeedVault(createMemoryStore());
    const { address } = await vault.save({ kind: "seed", seed: key().seed! }, PASSWORD);
    for (const password of notPasswords) {
      await expect(vault.changePassword(address, PASSWORD, untyped<string>(password), { allowWeakPassword: true })).rejects.toMatchObject({
        code: "weak-password",
      });
    }
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(key().seed);
  });

  it("the container functions refuse them too", async () => {
    const address = key().classicAddress;
    const plaintext = encodeLocalWalletSecret({ kind: "seed", seed: key().seed! });
    for (const password of notPasswords) {
      await expect(encryptSeedVaultContainer(address, plaintext, untyped<string>(password))).rejects.toMatchObject({ code: "weak-password" });
    }
    for (const bad of [undefined, null, "", "undefined", "not-an-address", classicAddressToXAddress(address, false, false)]) {
      await expect(encryptSeedVaultContainer(untyped<string>(bad), plaintext, PASSWORD)).rejects.toMatchObject({ code: "invalid-container" });
    }
    await expect(encryptSeedVaultContainer(address, untyped<Uint8Array>("plain text"), PASSWORD)).rejects.toMatchObject({
      code: "invalid-container",
    });
    const container = await encryptSeedVaultContainer(address, plaintext, PASSWORD);
    for (const password of [undefined, null, {}, ["x"]]) {
      await expect(decryptSeedVaultContainer(address, container, untyped<string>(password))).rejects.toMatchObject({ code: "decrypt-failed" });
    }
    await expect(decryptSeedVaultContainer(untyped<string>(undefined), container, PASSWORD)).rejects.toMatchObject({
      code: "invalid-container",
    });
  });

  it("an oversized container string is refused before it is decoded", () => {
    const base = { version: 1, kdf: "PBKDF2-SHA-256", iterations: 600000, cipher: "AES-256-GCM", salt: "A".repeat(22) + "==", iv: "A".repeat(16) };
    expect(() => parseSeedVaultContainer({ ...base, ciphertext: "A".repeat(8 * 1024 * 1024) })).toThrowError(
      expect.objectContaining({ code: "invalid-container" }),
    );
    expect(() => parseSeedVaultContainer({ ...base, salt: "A".repeat(4 * 1024 * 1024), ciphertext: "AAAA" })).toThrowError(
      expect.objectContaining({ code: "invalid-container" }),
    );
  });

  it("backup functions refuse non-text and non-addresses", async () => {
    const address = key().classicAddress;
    const container = await encryptSeedVaultContainer(address, encodeLocalWalletSecret({ kind: "seed", seed: key().seed! }), PASSWORD);
    expect(() => serializeSeedVaultBackup("not-an-address", container)).toThrowError(expect.objectContaining({ code: "invalid-container" }));
    expect(() => parseSeedVaultBackup(untyped<string>(undefined))).toThrowError(expect.objectContaining({ code: "invalid-container" }));
    await expect(createSeedVault(createMemoryStore()).importBackup(untyped<string>({}), PASSWORD)).rejects.toMatchObject({
      code: "invalid-container",
    });
  });
});

describe("secrets of the wrong shape", () => {
  it("unknown kinds, types and algorithms are refused, never defaulted", async () => {
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>({ type: "wif", value: "x" }))).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>(null))).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>({ type: "seed" }))).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>({ type: "mnemonic", value: "one two" }))).rejects.toMatchObject({
      code: "invalid-secret",
    });
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>({ type: "xaman", value: [1, 2, 3, 4, 5, 6, 7, 8] }))).rejects.toMatchObject({
      code: "invalid-secret",
    });
    await expect(deriveLocalWallet(untyped<LocalWalletSecret>({ kind: "x" }))).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(generateLocalWalletSecret(untyped({ algorithm: "SECP256K1" }))).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(generateLocalWalletSecret(untyped({ algorithm: "ecdsa-secp256k1" }))).rejects.toMatchObject({ code: "invalid-secret" });
    const vault = createSeedVault(createMemoryStore());
    await expect(vault.save(untyped<LocalWalletSecret>(null), PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    await expect(vault.addressOf(untyped<LocalWalletSecret>({ kind: "nope" }))).rejects.toMatchObject({ code: "invalid-secret" });
  });

  it("a seed's algorithm follows its encoding unless the caller names one", async () => {
    const seed = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"; // published "masterpassphrase" seed
    const vault = createSeedVault(createMemoryStore());
    expect(await vault.addressOf(await createLocalWalletSecret({ type: "seed", value: seed }))).toBe("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
    const asEd = await createLocalWalletSecret({ type: "seed", value: seed, algorithm: "ed25519" });
    // The same 16 bytes under Ed25519, which is what xrpl.js Wallet.fromSeed derives by default.
    expect(await vault.addressOf(asEd)).toBe(Wallet.fromSeed(seed).classicAddress);
    expect(asEd).toMatchObject({ kind: "seed", seed: expect.stringMatching(/^sEd/u) });
    const back = await createLocalWalletSecret({ type: "seed", value: (asEd as { seed: string }).seed, algorithm: "secp256k1" });
    expect(back).toEqual({ kind: "seed", seed });
    await expect(createLocalWalletSecret(untyped<LocalWalletImportInput>({ type: "seed", value: seed, algorithm: "rsa" }))).rejects.toMatchObject({
      code: "invalid-secret",
    });
  });

  it("stores mnemonic words in their wordlist spelling", async () => {
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ");
    const fullWidth = ["ａbandon", ...words.slice(1)];
    await expect(createLocalWalletSecret({ type: "mnemonic", value: fullWidth })).resolves.toEqual({ kind: "mnemonic", passphrase: "", words });
  });

  it("wipes every BIP-32 node it derived", async () => {
    const wipe = vi.spyOn(HDKey.prototype, "wipePrivateData");
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ");
    await deriveLocalWallet({ kind: "mnemonic", passphrase: "", words });
    expect(wipe).toHaveBeenCalledTimes(6); // master + five levels of m/44'/144'/0'/0/0
    for (const node of wipe.mock.instances as HDKey[]) expect(Array.from(node.chainCode ?? [1]).every((byte) => byte === 0)).toBe(true);
  });
});

describe("stores refuse what they could not read back", () => {
  const containerFor = (address: string) =>
    encryptSeedVaultContainer(address, encodeLocalWalletSecret({ kind: "seed", seed: key().seed! }), PASSWORD);
  const stores: Array<[string, () => SeedVaultStore]> = [
    ["memory", () => createMemoryStore()],
    ["file", () => createFileStore(join(tempDir(), "vault.json"))],
    ["indexeddb", () => createIndexedDbStore(() => new IDBFactory())],
  ];

  it.each(stores)("%s store: a record keyed by something else than a classic address", async (_name, create) => {
    const store = create();
    const good = key().classicAddress;
    const container = await containerFor(good);
    for (const bad of ["alice", "", "__proto__", classicAddressToXAddress(good, false, false), untyped<string>(undefined)]) {
      await expect(store.add({ address: bad, container })).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.overwrite({ address: bad, container })).rejects.toMatchObject({ code: "invalid-container" });
    }
    // Still usable afterwards.
    await store.add({ address: good, container });
    expect(await store.listAddresses()).toEqual([good]);
  });

  it("file store: unknown top-level keys are refused, not dropped on the next write", async () => {
    const path = join(tempDir(), "vault.json");
    writeFileSync(path, JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: {}, note: "mine" }));
    await expect(createFileStore(path).listAddresses()).rejects.toMatchObject({ code: "invalid-container" });
  });

  it("file store: reading creates neither directories nor lock files", async () => {
    const directory = join(tempDir(), "missing", "deeper");
    const store = createFileStore(join(directory, "vault.json"));
    expect(await store.listAddresses()).toEqual([]);
    expect(await store.get(key().classicAddress)).toBeNull();
    expect(existsSync(directory)).toBe(false);
  });

  it("file store: removes only its own leftovers", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const old = new Date(Date.now() - 3_600_000);
    // An old temporary file of a version before 1.0.2 and an old moved-aside lock.
    const oldTemporary = "vault.json.0123456789ab.tmp";
    const mine = [oldTemporary, "vault.json.0123456789ab.stale"];
    const theirs = ["vault.json.notes.tmp", "vault.json.2025-backup.stale", "vault.json.tmp", "vault.json.0123456789abcd.tmp"];
    // Windows keeps the temporary file: a removal by name could follow it over the vault.
    if (process.platform === "win32") theirs.push(oldTemporary);
    for (const name of new Set([...mine, ...theirs])) {
      writeFileSync(join(directory, name), "x");
      utimesSync(join(directory, name), old, old);
    }
    // An old moved-aside folder of a writer, with the one file a writer keeps in it.
    const folder = "vault.json.aaaaaaaaaaaa.stale";
    mkdirSync(join(directory, folder));
    writeFileSync(join(directory, folder, "next"), "x");
    utimesSync(join(directory, folder), old, old);
    // Such a folder with anything else in it is kept, and so is what is in it.
    const foreign = "vault.json.dddddddddddd.stale";
    mkdirSync(join(directory, foreign));
    writeFileSync(join(directory, foreign, "keep.txt"), "mine");
    utimesSync(join(directory, foreign), old, old);
    theirs.push(foreign);
    // Fresh ones stay: a writer of a version before 1.0.2 may still be at
    // work on the first, and the second was moved a moment ago.
    for (const fresh of ["vault.json.ba9876543210.tmp", "vault.json.ba9876543210.stale"]) {
      writeFileSync(join(directory, fresh), "x");
      theirs.push(fresh);
    }
    // Something that is neither a file nor a folder stays, whatever its age.
    if (process.platform !== "win32") {
      for (const name of ["vault.json.bbbbbbbbbbbb.stale", "vault.json.cccccccccccc.tmp"]) {
        symlinkSync(join(directory, "elsewhere"), join(directory, name));
        lutimesSync(join(directory, name), old, old);
        theirs.push(name);
      }
    }
    const address = key().classicAddress;
    await createFileStore(path).add({ address, container: await containerFor(address) });
    expect(readdirSync(directory).sort()).toEqual(["vault.json", ...theirs].sort());
    expect(readdirSync(join(directory, foreign))).toEqual(["keep.txt"]);
  });

  it("file store: a lock dated in the future does not block forever", async () => {
    const path = join(tempDir(), "vault.json");
    writeFileSync(`${path}.lock`, "1:crashed");
    const future = new Date(Date.now() + 86_400_000);
    utimesSync(`${path}.lock`, future, future);
    const address = key().classicAddress;
    await createFileStore(path).add({ address, container: await containerFor(address) });
    expect(await createFileStore(path).listAddresses()).toEqual([address]);
  }, 15_000);
});

describe("messages", () => {
  it("only text is signed or verified", () => {
    const wallet = key();
    const nul = "CLM\u0000payload";
    for (const message of [[nul], ["a", "b"], { length: 1, includes: () => false, toString: () => nul }, 42, null, undefined]) {
      expect(() => signMessage(wallet, untyped<string>(message))).toThrow(/not text/u);
    }
    const signed = signMessage(wallet, "a,b");
    expect(verifyMessage({ ...signed, message: untyped<string>(["a", "b"]) })).toBe(false);
    expect(verifyMessage(untyped(null))).toBe(false);
  });

  it("a result bound to no address proves nothing and does not verify", () => {
    const { message, publicKey, signature, signerAddress } = signMessage(key(), "hello");
    expect(verifyMessage({ message, publicKey, signature })).toBe(false);
    expect(verifyMessage({ message, publicKey, signature }, signerAddress)).toBe(true);
    expect(verifyMessage({ message, publicKey, signature, signerAddress })).toBe(true);
  });

  it("accepts only the canonical encodings of key and signature", () => {
    const secp = Wallet.fromEntropy(new Uint8Array(16).fill(72), { algorithm: ECDSA.secp256k1 });
    for (const wallet of [key(), secp]) {
      const signed = signMessage(wallet, "hello");
      expect(verifyMessage(signed)).toBe(true);
      expect(verifyMessage({ ...signed, signature: signed.signature.toLowerCase() })).toBe(false);
      expect(verifyMessage({ ...signed, publicKey: signed.publicKey.toLowerCase() })).toBe(false);
      expect(verifyMessage({ ...signed, signature: untyped<string>(Uint8Array.from(Buffer.from(signed.signature, "hex"))) })).toBe(false);
    }
    // An uncompressed secp256k1 key is not an account key.
    expect(verifyMessage({ ...signMessage(secp, "hello"), publicKey: `04${"11".repeat(64)}`, signerAddress: undefined }, secp.classicAddress)).toBe(false);
  });
});

describe("what is signed is what was given", () => {
  const wallet = key();
  const payment = (extra: Record<string, unknown> = {}): PreparedTransaction =>
    untyped<PreparedTransaction>({
      TransactionType: "Payment",
      Account: wallet.classicAddress,
      Destination: DESTINATION,
      Amount: "1000000",
      Fee: "12",
      Sequence: 1,
      LastLedgerSequence: 50,
      ...extra,
    });
  const both = (tx: PreparedTransaction) => [() => signTransaction(wallet, tx), () => inspectTransaction(wallet.classicAddress, tx)];

  it("refuses keys the XRPL encoding would silently skip", () => {
    // As JSON text, the way a transaction file arrives: "__proto__" is then an own key.
    const skipped = [
      '"__proto__":{"a":1}',
      '"amount":"5"',
    ];
    for (const extra of skipped) {
      const tx = JSON.parse(`${JSON.stringify(payment()).slice(0, -1)},${extra}}`) as PreparedTransaction;
      for (const run of both(tx)) expect(run).toThrow(/would not carry as written/u);
    }
    const skippedKeys: Array<Record<string, unknown>> = [
      { amount: "5" },
      { destinationTag: 777 },
      { "\u200bDestinationTag": 12345678 },
      { " Destination": wallet.classicAddress },
      { "1DestinationTag": 1 },
      { constructor: "x" },
      { Memos: [{ Memo: { MemoData: "AB", memoType: "CD" } }] },
    ];
    for (const extra of skippedKeys) {
      for (const run of both(payment(extra))) expect(run).toThrow(/nothing was signed/u);
    }
  });

  it("refuses amounts written in a form the encoder reads leniently", () => {
    for (const Amount of ["0x2540BE400", " 1000000", "1000000 ", "1_000"]) {
      for (const run of both(payment({ Amount }))) expect(run).toThrow(/nothing was signed/u);
    }
    // Plain numbers, also inside issued-currency amounts, are fine.
    const issued = payment({ Amount: { currency: "USD", issuer: DESTINATION, value: "10.0" }, Memos: [{ Memo: { MemoData: "AB" } }] });
    expect(decode(signTransaction(wallet, issued).tx_blob)).toMatchObject({ Amount: { value: "10" } });
  });

  it("does not repeat a rejected value in the error", () => {
    const hostile = "\u001b[2JUNTRUSTED-VALUE";
    for (const extra of [{ Amount: hostile }, { TransactionType: hostile }, { InvoiceID: hostile }, { [`X${hostile}`]: 1 }]) {
      for (const run of both(payment(extra))) {
        expect(run).toThrow();
        try {
          run();
        } catch (error) {
          expect(String((error as Error).message)).not.toMatch(/UNTRUSTED|\u001b/u);
        }
      }
    }
  });

  it("an X-address Account is the same account only without a tag", () => {
    const plain = classicAddressToXAddress(wallet.classicAddress, false, false);
    const signed = decode(signTransaction(wallet, payment({ Account: plain })).tx_blob);
    expect(signed.Account).toBe(wallet.classicAddress);
    expect(signed).not.toHaveProperty("SourceTag");
    const tagged = classicAddressToXAddress(wallet.classicAddress, 4242, false);
    for (const run of both(payment({ Account: tagged }))) expect(run).toThrow(/X-address with a tag/u);
    const other = classicAddressToXAddress(DESTINATION, false, false);
    for (const run of both(payment({ Account: other }))) expect(run).toThrow(/not for this account/u);
    for (const Account of [[wallet.classicAddress], 5, { toString: () => wallet.classicAddress }]) {
      for (const run of both(payment({ Account }))) expect(run).toThrow(/not for this account|not plain JSON/u);
    }
  });

  it("refuses signature fields, missing or mistyped sequence fields, and non-objects", () => {
    for (const extra of [{ TxnSignature: "" }, { TxnSignature: "AB" }, { Signers: [] }]) {
      for (const run of both(payment(extra))) expect(run).toThrow(/already carries a signature/u);
    }
    for (const extra of [{ Sequence: "1" }, { Sequence: -1 }, { Sequence: 1.5 }, { Sequence: 2 ** 32 }]) {
      for (const run of both(payment(extra))) expect(run).toThrow(/Sequence is not a valid/u);
    }
    for (const run of both(payment({ Fee: null }))) expect(run).toThrow(/has no Fee/u);
    for (const run of both(payment({ Fee: "1".repeat(20) }))) expect(run).toThrow(/whole number/u);
    for (const tx of [undefined, null, [], "tx"]) {
      for (const run of both(untyped<PreparedTransaction>(tx))) expect(run).toThrow(/not an object/u);
    }
    expect(() => signTransaction(wallet, payment(), untyped({ maxFeeDrops: {} }))).toThrow(/maxFeeDrops/u);
  });

  it("replaces a caller-supplied SigningPubKey with the signer's", () => {
    const signed = decode(signTransaction(wallet, payment({ SigningPubKey: key(73).publicKey })).tx_blob);
    expect(signed.SigningPubKey).toBe(wallet.publicKey);
  });

  it("inspectTransaction shows the transaction as it will be encoded", () => {
    const destination = classicAddressToXAddress(DESTINATION, 99, false);
    const shown = inspectTransaction(wallet.classicAddress, payment({ Destination: destination, Account: undefined }));
    expect(shown).toMatchObject({ Account: wallet.classicAddress, Destination: DESTINATION, DestinationTag: 99, Amount: "1000000" });
    expect(shown).not.toHaveProperty("SigningPubKey");
    expect(decode(signTransaction(wallet, payment({ Destination: destination })).tx_blob)).toMatchObject(shown);
  });
});

describe("the encoded transaction equals the given one", () => {
  const wallet = key();
  const A = wallet.classicAddress;
  const common = { Account: A, Fee: "12", Sequence: 1, LastLedgerSequence: 50 };
  const tx = (fields: Record<string, unknown>) => untyped<PreparedTransaction>({ ...common, ...fields });
  const both = (transaction: PreparedTransaction) => [() => signTransaction(wallet, transaction), () => inspectTransaction(A, transaction)];
  const NFT = "A".repeat(64);

  it("refuses every value the encoder would read as something else", () => {
    const hostile: Array<Record<string, unknown>> = [
      { TransactionType: "NFTokenCreateOffer", NFTokenID: NFT, Amount: "0", Flags: 1, Expiration: "9e8" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", DestinationTag: "1e3" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", DestinationTag: "0x10" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", DestinationTag: "12" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "010" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", Memos: [{ Memo: { MemoData: "ABC" } }] },
      { TransactionType: "Payment", Destination: "", Amount: "1" },
      { TransactionType: "SetRegularKey", RegularKey: "" },
      { TransactionType: "TrustSet", LimitAmount: { currency: "US\u0144", issuer: DESTINATION, value: "1" } },
      { TransactionType: "TrustSet", LimitAmount: { currency: "USD", issuer: "0000000000000000000000000000000000000001", value: "1" } },
      { TransactionType: "TrustSet", LimitAmount: { currency: "USD", issuer: DESTINATION, value: "0x1.8" } },
      { TransactionType: "TrustSet", LimitAmount: { currency: "USD", issuer: DESTINATION, value: " 10.5 " } },
      {
        TransactionType: "SignerListSet",
        SignerQuorum: 1,
        SignerEntries: [{ SignerEntry: { Account: classicAddressToXAddress(DESTINATION, 77, false), SignerWeight: 1 } }],
      },
      { TransactionType: "Payment", Destination: classicAddressToXAddress(DESTINATION, 9, false), DestinationTag: 9, Amount: "1" },
      { TransactionType: "UNLModify" },
      { TransactionType: 0, Destination: DESTINATION, Amount: "1" },
      { TransactionType: "Payment" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", Account: "" },
    ];
    for (const fields of hostile) for (const run of both(tx(fields))) expect(run).toThrow();
  });

  it("accepts ordinary transactions, with harmless spellings", () => {
    const fine: Array<Record<string, unknown>> = [
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1000", DestinationTag: 5, InvoiceID: "ab".repeat(32), Memos: [{ Memo: { MemoData: "ab01" } }] },
      // Path steps as rippled's path finding returns them.
      {
        TransactionType: "Payment",
        Destination: DESTINATION,
        Amount: { currency: "USD", issuer: DESTINATION, value: "10.50" },
        SendMax: { currency: "EUR", issuer: DESTINATION, value: "1e2" },
        Paths: [[{ account: DESTINATION, type: 1, type_hex: "0000000000000001" }, { currency: "USD", issuer: DESTINATION, type: 48, type_hex: "0000000000000030" }]],
      },
      { TransactionType: "Payment", Destination: classicAddressToXAddress(DESTINATION, 9, false), Amount: "1" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", DestinationTag: null },
      { TransactionType: "OfferCreate", TakerGets: "1000", TakerPays: { currency: "USD", issuer: DESTINATION, value: "0.001" }, Expiration: 800000000 },
      { TransactionType: "TrustSet", LimitAmount: { currency: "USD", issuer: DESTINATION, value: "1000000000" }, Flags: 131072 },
      { TransactionType: "AccountSet", Sequence: 0, TicketSequence: 9, Domain: "6578616d706c652e636f6d" },
      { TransactionType: "SignerListSet", SignerQuorum: 1, SignerEntries: [{ SignerEntry: { Account: DESTINATION, SignerWeight: 1 } }] },
      { TransactionType: "NFTokenMint", NFTokenTaxon: 0, URI: "697066733A2F2F", Flags: 8, TransferFee: 10 },
    ];
    for (const fields of fine) {
      const shown = inspectTransaction(A, tx(fields));
      const { SigningPubKey, TxnSignature, ...signed } = decode(signTransaction(wallet, tx(fields)).tx_blob);
      expect(SigningPubKey).toBe(wallet.publicKey);
      expect(TxnSignature).toMatch(/^[0-9A-F]+$/u);
      expect(signed).toEqual(shown);
    }
  });

  it("works on a plain copy: live objects cannot show one value and sign another", () => {
    let reads = 0;
    const live = {
      currency: "USD",
      issuer: DESTINATION,
      get value() {
        reads += 1;
        return reads > 1 ? "1000000" : "1";
      },
    };
    for (const run of both(tx({ TransactionType: "TrustSet", LimitAmount: live }))) expect(run).toThrow(/not plain JSON/u);
    const inherited = Object.assign(Object.create({ DestinationTag: 777 }) as object, { ...common, TransactionType: "Payment", Destination: DESTINATION, Amount: "1" });
    for (const run of both(untyped<PreparedTransaction>(inherited))) expect(run).toThrow(/not plain JSON/u);
    expect(() => inspectTransaction(untyped<string>({ toString: () => A }), tx({ TransactionType: "AccountSet" }))).toThrow(/classic XRPL address/u);
  });
});

describe("vault and stores with wrong input", () => {
  const containerFor = (address: string) =>
    encryptSeedVaultContainer(address, encodeLocalWalletSecret({ kind: "seed", seed: key().seed! }), PASSWORD);

  it("vault methods refuse a non-address instead of answering not-found", async () => {
    const vault = createSeedVault(createMemoryStore());
    for (const bad of ["alice", "", undefined, null, 5, {}]) {
      const address = untyped<string>(bad);
      await expect(vault.has(address)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(vault.reveal(address, PASSWORD)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(vault.remove(address)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(vault.exportBackup(address)).rejects.toMatchObject({ code: "invalid-container" });
    }
    await expect(vault.has(key().classicAddress)).resolves.toBe(false);
  });

  it("options must be exactly true, and a password must be well-formed text", async () => {
    const vault = createSeedVault(createMemoryStore());
    const secret = { kind: "seed" as const, seed: key().seed! };
    await vault.save(secret, PASSWORD);
    await expect(vault.save(secret, PASSWORD, untyped({ overwrite: "false" }))).rejects.toMatchObject({ code: "exists" });
    await expect(vault.save(secret, "short", untyped({ allowWeakPassword: "false", overwrite: true }))).rejects.toMatchObject({ code: "weak-password" });
    await expect(vault.save(secret, "\uD800aaaaaaaa", { overwrite: true })).rejects.toMatchObject({ code: "weak-password" });
  });

  it("revertPasswordChange needs the whole change", async () => {
    const vault = createSeedVault(createMemoryStore());
    const { address } = await vault.save({ kind: "seed", seed: key().seed! }, PASSWORD);
    const change = await vault.changePassword(address, PASSWORD, `${PASSWORD}!`);
    for (const broken of [{ address, previous: change.previous }, { address: "alice", next: change.next, previous: change.previous }, null]) {
      await expect(vault.revertPasswordChange(untyped(broken))).rejects.toMatchObject({ code: "invalid-container" });
    }
    await vault.revertPasswordChange(change);
    await expect(vault.reveal(address, PASSWORD)).resolves.toBe(key().seed);
  });

  it("a backup saved with a BOM still imports, and the file name cannot carry a path", async () => {
    const source = createSeedVault(createMemoryStore());
    const { address } = await source.save({ kind: "seed", seed: key().seed! }, PASSWORD);
    const backup = `\uFEFF${await source.exportBackup(address)}`;
    await expect(createSeedVault(createMemoryStore()).importBackup(backup, PASSWORD)).resolves.toEqual({ address });
    expect(seedVaultBackupFileName(address)).toBe(`xrpl-wallet-backup-${address}.json`);
    expect(() => seedVaultBackupFileName("../../x")).toThrowError(expect.objectContaining({ code: "invalid-container" }));
  });

  it("stores take only a classic address string as a key, and only valid containers", async () => {
    const address = key().classicAddress;
    const container = await containerFor(address);
    const factory = new IDBFactory();
    const stores: SeedVaultStore[] = [createMemoryStore(), createFileStore(join(tempDir(), "vault.json")), createIndexedDbStore(() => factory)];
    for (const store of stores) {
      await store.add({ address, container });
      const disguised = untyped<string>({ toString: () => address });
      await expect(store.add({ address: disguised, container })).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.get(disguised)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.remove(disguised)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.replace(disguised, container, container)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.replace(address, untyped(undefined), container)).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.add(untyped(null))).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.overwrite({ address, container: untyped({ ...container, iterations: 1 }) })).rejects.toMatchObject({ code: "invalid-container" });
      expect(await store.get(address)).toEqual({ address, container });
    }
    // IndexedDB would take a key range as a key and act on every record in it.
    const range = untyped<string>(IDBKeyRange.bound("r", "s"));
    await expect(stores[2]!.remove(range)).rejects.toMatchObject({ code: "invalid-container" });
    expect(await stores[2]!.listAddresses()).toEqual([address]);
  });

  it("indexeddb store keeps fields another app version stores next to the container", async () => {
    const factory = new IDBFactory();
    const store = createIndexedDbStore(() => factory);
    const address = key().classicAddress;
    const container = await containerFor(address);
    await store.add({ address, container });
    const withRow = async <T>(mode: IDBTransactionMode, body: (rows: IDBObjectStore) => IDBRequest<T>): Promise<T> =>
      new Promise((resolve, reject) => {
        const open = factory.open("xrpl-seed-vault", 1);
        open.onsuccess = () => {
          const request = body(open.result.transaction("wallets", mode).objectStore("wallets"));
          request.onsuccess = () => {
            open.result.close();
            resolve(request.result);
          };
          request.onerror = () => reject(request.error);
        };
      });
    await withRow("readwrite", (rows) => rows.put({ address, container, label: "savings" }));
    const next = await containerFor(address);
    await store.replace(address, container, next);
    expect(await withRow("readonly", (rows) => rows.get(address))).toEqual({ address, container: next, label: "savings" });
    await store.overwrite({ address, container });
    expect(await withRow("readonly", (rows) => rows.get(address))).toEqual({ address, container, label: "savings" });
  });

  it("file store never writes a file larger than it will read", async () => {
    const path = join(tempDir(), "vault.json");
    const address = key().classicAddress;
    const container = await containerFor(address);
    // Fill the file to just under the 4 MiB limit with well-formed records.
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const fake = (index: number) => {
      let text = "";
      for (let rest = index, digit = 0; digit < 6; digit += 1, rest = Math.floor(rest / 58)) text += alphabet[rest % 58];
      return `r${"1".repeat(24)}${text}`;
    };
    const perRecord = JSON.stringify({ [fake(0)]: container }, null, 2).length + 8;
    const count = Math.floor((4 * 1024 * 1024) / perRecord) + 40;
    let records: Record<string, unknown> = {};
    let text = "";
    for (let size = count; ; size -= 1) {
      records = Object.fromEntries(Array.from({ length: size }, (_, index) => [fake(index), container]));
      text = `${JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records }, null, 2)}\n`;
      if (Buffer.byteLength(text) <= 4 * 1024 * 1024) break;
    }
    writeFileSync(path, text);
    const store = createFileStore(path);
    const before = (await store.listAddresses()).length;
    await expect(store.add({ address, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    // Nothing was written, and the vault still opens.
    expect((await store.listAddresses()).length).toBe(before);
    await store.remove(fake(0));
    await store.add({ address, container });
    expect(await store.get(address)).toEqual({ address, container });
  });
});

describe("signing edge cases and constructor arguments", () => {
  const wallet = key();
  const A = wallet.classicAddress;
  const common = { Account: A, Fee: "12", Sequence: 1, LastLedgerSequence: 50 };
  const tx = (fields: Record<string, unknown>) => untyped<PreparedTransaction>({ ...common, ...fields });
  const both = (transaction: PreparedTransaction) => [() => signTransaction(wallet, transaction), () => inspectTransaction(A, transaction)];

  it("the dependency's warnings, which quote the input, are never printed", () => {
    const warn = vi.spyOn(console, "warn");
    const hostile = Buffer.from("\u001b[8m\u001b[2J\u001b[H").toString("hex").toUpperCase();
    for (const run of both(tx({ TransactionType: "MPTokenIssuanceCreate", MPTokenMetadata: hostile }))) {
      try {
        run();
      } catch {
        // Accepted or refused: either way nothing may be logged.
      }
    }
    expect(warn).not.toHaveBeenCalled();
    // And the caller's console is left as it was.
    console.warn("still works");
    expect(warn).toHaveBeenCalledWith("still works");
  });

  it("odd-length hex that also reads as a number is refused", () => {
    const odd: Array<Record<string, unknown>> = [
      { TransactionType: "DIDSet", Data: "617474657374e00" },
      { TransactionType: "DIDSet", Data: "0e12345" },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", Memos: [{ Memo: { MemoData: "0e999" } }] },
      { TransactionType: "Payment", Destination: DESTINATION, Amount: "1", InvoiceID: `0e${"1".repeat(63)}` },
    ];
    for (const fields of odd) for (const run of both(tx(fields))) expect(run).toThrow(/nothing was signed/u);
    // 64-bit integers may be given as short hex; they are signed as that hex value.
    for (const AssetPrice of ["740", "2a4", "2A4", "00000000000002A4"]) {
      const oracle = tx({
        TransactionType: "OracleSet",
        OracleDocumentID: 1,
        LastUpdateTime: 1_700_000_000,
        Provider: "70726F76",
        AssetClass: "63757272656E6379",
        PriceDataSeries: [{ PriceData: { BaseAsset: "XRP", QuoteAsset: "USD", AssetPrice, Scale: 3 } }],
      });
      const shown = inspectTransaction(A, oracle) as { PriceDataSeries: Array<{ PriceData: { AssetPrice: string } }> };
      expect(shown.PriceDataSeries[0]!.PriceData.AssetPrice).toBe(AssetPrice.toUpperCase().padStart(16, "0"));
      expect(() => signTransaction(wallet, oracle)).not.toThrow();
    }
  });

  it("wrong-typed secrets, callbacks and constructor arguments fail with a code", async () => {
    const vault = createSeedVault(createMemoryStore());
    for (const secret of [{ kind: "seed", seed: 1n }, { kind: "hex", privateKey: {} }, { kind: "mnemonic", words: "a b", passphrase: "" }, { kind: "mnemonic", words: ["a"], passphrase: 1 }]) {
      await expect(vault.save(untyped<LocalWalletSecret>(secret), PASSWORD)).rejects.toMatchObject({ code: "invalid-secret" });
    }
    const { address } = await vault.save({ kind: "seed", seed: key().seed! }, PASSWORD);
    const decrypt = vi.spyOn(globalThis.crypto.subtle, "decrypt");
    await expect(vault.withWallet(address, PASSWORD, untyped(undefined))).rejects.toMatchObject({ code: "invalid-secret" });
    expect(decrypt).not.toHaveBeenCalled();
    for (const path of [undefined, null, 5, {}, ""]) {
      expect(() => createFileStore(untyped<string>(path))).toThrowError(expect.objectContaining({ code: "storage-unavailable" }));
    }
    for (const initial of [null, 5, {}]) {
      expect(() => createMemoryStore(untyped(initial))).toThrowError(expect.objectContaining({ code: "invalid-container" }));
    }
  });

  it("importBackup reports a store that did not keep the record", async () => {
    const source = createSeedVault(createMemoryStore());
    const { address } = await source.save({ kind: "seed", seed: key().seed! }, PASSWORD);
    const backup = await source.exportBackup(address);
    const base = createMemoryStore();
    const lying: SeedVaultStore = { ...base, add: async () => undefined, overwrite: async () => undefined };
    await expect(createSeedVault(lying).importBackup(backup, PASSWORD)).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(createSeedVault(lying).importBackup(backup, PASSWORD, { overwrite: true })).rejects.toMatchObject({ code: "storage-unavailable" });
    const target = createSeedVault(createMemoryStore());
    await target.importBackup(backup, PASSWORD);
    await expect(target.importBackup(backup, PASSWORD)).rejects.toMatchObject({ code: "exists" });
    await expect(target.importBackup(backup, PASSWORD, { overwrite: true })).resolves.toEqual({ address });
  });

  it("file store: something that is not a file at the lock path is refused, and left alone", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    mkdirSync(`${path}.lock`);
    writeFileSync(join(`${path}.lock`, "keep.txt"), "mine");
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(`${path}.lock`, old, old);
    const address = key().classicAddress;
    const container = await encryptSeedVaultContainer(address, encodeLocalWalletSecret({ kind: "seed", seed: key().seed! }), PASSWORD);
    await expect(createFileStore(path).add({ address, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    expect(readdirSync(directory)).toEqual(["vault.json.lock"]);
    expect(existsSync(join(`${path}.lock`, "keep.txt"))).toBe(true);
    // Reads need no lock and are not held up by it.
    await expect(createFileStore(path).listAddresses()).resolves.toEqual([]);
  });
});

describe("checks that another check would otherwise hide", () => {
  it("a password that is not text never opens a container, even one locked with its text form", async () => {
    const address = key().classicAddress;
    const plaintext = encodeLocalWalletSecret({ kind: "seed", seed: key().seed! });
    const container = await encryptSeedVaultContainer(address, plaintext, "[object Object]");
    await expect(decryptSeedVaultContainer(address, container, untyped<string>({}))).rejects.toMatchObject({ code: "decrypt-failed" });
    await expect(decryptSeedVaultContainer(address, container, "[object Object]")).resolves.toBeInstanceOf(Uint8Array);
  });

  it("a hex key wrapped in an array is not a key", () => {
    const privateKey = `ED${"1".repeat(64)}`;
    expect(() => encodeLocalWalletSecret(untyped<LocalWalletSecret>({ kind: "hex", privateKey: [privateKey] }))).toThrowError(
      expect.objectContaining({ code: "invalid-secret" }),
    );
  });

  it("the vault refuses a non-address before it asks the store", async () => {
    const calls: string[] = [];
    const base = createMemoryStore();
    const open: SeedVaultStore = {
      ...base,
      get: async (address) => {
        calls.push(String(address));
        return null;
      },
    };
    const vault = createSeedVault(open);
    await expect(vault.has("alice")).rejects.toMatchObject({ code: "invalid-container" });
    await expect(vault.exportBackup("alice")).rejects.toMatchObject({ code: "invalid-container" });
    expect(calls).toEqual([]);
  });

  it("a transaction with a number that is not finite is not plain data", () => {
    const wallet = key();
    const tx = untyped<PreparedTransaction>({
      TransactionType: "AccountSet",
      Account: wallet.classicAddress,
      Fee: "12",
      Sequence: 1,
      LastLedgerSequence: 50,
      SetFlag: Number.NaN,
    });
    expect(() => signTransaction(wallet, tx)).toThrow(/not plain JSON/u);
    expect(() => inspectTransaction(wallet.classicAddress, tx)).toThrow(/not plain JSON/u);
  });

  it("file store: removing a record that is not there is not-found", async () => {
    const store = createFileStore(join(tempDir(), "vault.json"));
    await expect(store.remove(key().classicAddress)).rejects.toMatchObject({ code: "not-found" });
  });
});
