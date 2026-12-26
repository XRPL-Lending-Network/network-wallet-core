// Checks that only fire when something outside the lock interferes, and
// checks that one store layer would otherwise hide. Only throwaway keys.
import { mkdtempSync, readFileSync, readdirSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import * as realFs from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ECDSA, Wallet } from "xrpl";
import { describe, expect, it, vi } from "vitest";

/** Called once, right after the writer creates its temporary file (after load, before its final check). */
let onTemporaryFile: ((path: string) => void) | null = null;

vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...original,
    open: (async (...args: Parameters<typeof original.open>) => {
      const handle = await original.open(...args);
      const [target, flags] = args;
      // A writer's temporary file is ".../<file>.<12 hex>.tmp/next".
      if (onTemporaryFile && flags === "wx" && /\.tmp[\\/]next$/u.test(String(target))) {
        const hook = onTemporaryFile;
        onTemporaryFile = null;
        hook(String(target));
      }
      return handle;
    }) as typeof original.open,
  };
});

const { deriveLocalWallet } = await import("../src/secret.js");
const { createFileStore } = await import("../src/stores/file.js");
const { createMemoryStore } = await import("../src/stores/memory.js");
const { createSeedVault } = await import("../src/vault.js");

const PASSWORD = "correct horse battery staple";
const tempPath = () => join(mkdtempSync(join(tmpdir(), "network-wallet-core-")), "vault.json");
const fixtureContainer = JSON.parse(readFileSync(new URL("./fixtures/backup-v1.json", import.meta.url), "utf8")).container;
const addressOf = (fill: number) => Wallet.fromEntropy(new Uint8Array(16).fill(fill), { algorithm: ECDSA.ed25519 }).classicAddress;

describe("file store final check", () => {
  it("fails with conflict, and keeps the other writer's data, when the file changed after it was loaded", async () => {
    const path = tempPath();
    const store = createFileStore(path);
    await store.add({ address: addressOf(60), container: fixtureContainer });
    // Another writer that ignored or lost the lock rewrites the file mid-operation.
    const intruder = JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: { [addressOf(61)]: fixtureContainer } });
    onTemporaryFile = () => writeFileSync(path, intruder);
    await expect(store.add({ address: addressOf(62), container: fixtureContainer })).rejects.toMatchObject({ code: "conflict" });
    expect(readFileSync(path, "utf8")).toBe(intruder);
    const leftovers = (await realFs.readdir(join(path, ".."))).filter((name) => name.endsWith(".tmp"));
    expect(leftovers).toEqual([]);
  });

  it("fails with conflict when its lock was taken over during the operation", async () => {
    const path = tempPath();
    const store = createFileStore(path);
    const lock = `${path}.lock`;
    const nextOwner = `2-${"a".repeat(32)}`;
    onTemporaryFile = () => {
      unlinkSync(join(lock, readdirSync(lock)[0]!));
      writeFileSync(join(lock, nextOwner), "");
    };
    await expect(store.add({ address: addressOf(63), container: fixtureContainer })).rejects.toMatchObject({ code: "conflict" });
    expect(readdirSync(lock)).toEqual([nextOwner]);
  });
});

describe("checks that a store would otherwise hide", () => {
  it("vault.remove reports not-found even with a store that ignores missing records", async () => {
    await expect(createSeedVault(createMemoryStore()).remove(addressOf(64))).rejects.toMatchObject({ code: "not-found" });
  });

  it("deriveLocalWallet refuses a non-normalised hex key instead of guessing the algorithm", async () => {
    await expect(deriveLocalWallet({ kind: "hex", privateKey: `ed${"22".repeat(32)}` })).rejects.toMatchObject({
      code: "invalid-secret",
    });
  });

  it("refuses a vault path that is a symlink", async (context) => {
    const dir = mkdtempSync(join(tmpdir(), "network-wallet-core-"));
    const real = join(dir, "real.json");
    writeFileSync(real, JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records: {} }));
    const link = join(dir, "vault.json");
    try {
      symlinkSync(real, link, "file");
    } catch {
      // Windows without Developer Mode cannot create file symlinks; CI covers Linux and macOS.
      context.skip();
      return;
    }
    await expect(createSeedVault(createFileStore(link)).save({ kind: "seed", seed: Wallet.fromEntropy(new Uint8Array(16).fill(65), { algorithm: ECDSA.ed25519 }).seed! }, PASSWORD)).rejects.toMatchObject({
      code: "storage-unavailable",
    });
  });
});
