// Stores under damage and interference: a vault file with repeated keys, a
// lock another program holds open, a writer that stalls, a file that grows
// while it is read, a browser database that never answers. Only throwaway keys.
import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";

import { IDBFactory } from "fake-indexeddb";
import { ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * Errors to throw from fs calls, consumed in order. `on` is the ending of
 * the path the call is made on (".lock" when left out). Lock acquisition
 * and release match the public lock path. Other renames match the source.
 */
let faults: Array<{ fn: "lstat" | "mkdir" | "open" | "readdir" | "rename" | "unlink"; on?: string; code: string; times: number }> = [];
/** Called once right before the writer renames its temporary file over the vault. */
let beforeSwap: (() => Promise<void>) | null = null;
/** Called once right before a waiter moves a lock aside. */
let beforeBreak: (() => void) | null = null;
let beforeReleaseDirectory: (() => void) | null = null;
/** Called once when a writer is about to move the folder of another writer aside. */
let onEvict: (() => void) | null = null;
/** Called once, with the path, right before the file in a folder that was moved aside is removed. */
let beforeRemoval: ((file: string) => Promise<void>) | null = null;
/** Called once after the size of the vault file was read from its open handle. */
let afterSizeCheck: (() => void) | null = null;
/** Called once after the vault path was looked at and before it is opened. */
let afterLook: (() => void) | null = null;
const seen = { bytesRead: 0, sizeChecks: 0 };
const isVault = (target: unknown) => String(target).endsWith("vault.json");
/** A writer's temporary file: ".../vault.json.<12 hex>.tmp/next". */
const isTemporary = (target: unknown) => /\.tmp[\\/]next$/u.test(String(target));
/** The same file after its folder was moved aside. */
const MOVED_FILE = `.stale${sep}next`;
const take = <T>(read: () => T | null, clear: () => void): T | null => {
  const hook = read();
  clear();
  return hook;
};

vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  const injected = (fn: "lstat" | "mkdir" | "open" | "readdir" | "rename" | "unlink", target: unknown, flags?: unknown) => {
    if (fn === "open" && flags !== "wx") return;
    const fault = faults.find((item) => item.fn === fn && item.times > 0 && (fn === "readdir" || String(target).endsWith(item.on ?? ".lock")));
    if (!fault) return;
    fault.times -= 1;
    throw Object.assign(new Error(`${fault.code}: injected`), { code: fault.code });
  };
  return {
    ...original,
    lstat: (async (...args: Parameters<typeof original.lstat>) => {
      injected("lstat", args[0]);
      const info = await original.lstat(...args);
      if (isVault(args[0])) take(() => afterLook, () => (afterLook = null))?.();
      return info;
    }) as typeof original.lstat,
    open: (async (...args: Parameters<typeof original.open>) => {
      injected("open", args[0], args[1]);
      const handle = await original.open(...args);
      if (typeof args[1] === "number" && isVault(args[0])) {
        const stat = handle.stat.bind(handle);
        const read = handle.read.bind(handle);
        handle.stat = (async (...statArgs: Parameters<typeof stat>) => {
          const info = await stat(...statArgs);
          seen.sizeChecks += 1;
          take(() => afterSizeCheck, () => (afterSizeCheck = null))?.();
          return info;
        }) as typeof handle.stat;
        handle.read = (async (...readArgs: unknown[]) => {
          const result = await (read as (...given: unknown[]) => Promise<{ bytesRead: number }>)(...readArgs);
          seen.bytesRead += result.bytesRead;
          return result;
        }) as typeof handle.read;
      }
      return handle;
    }) as typeof original.open,
    mkdir: (async (...args: Parameters<typeof original.mkdir>) => {
      injected("mkdir", args[0]);
      return original.mkdir(...args);
    }) as typeof original.mkdir,
    readdir: (async (...args: Parameters<typeof original.readdir>) => {
      injected("readdir", args[0]);
      return original.readdir(...args);
    }) as typeof original.readdir,
    rename: (async (...args: Parameters<typeof original.rename>) => {
      if (isTemporary(args[0])) await take(() => beforeSwap, () => (beforeSwap = null))?.();
      else if (String(args[0]).endsWith(".lock")) take(() => beforeBreak, () => (beforeBreak = null))?.();
      else if (String(args[0]).endsWith(".tmp")) take(() => onEvict, () => (onEvict = null))?.();
      injected("rename", String(args[0]).endsWith(".claim") ? args[1] : args[0]);
      return original.rename(...args);
    }) as typeof original.rename,
    unlink: (async (...args: Parameters<typeof original.unlink>) => {
      if (String(args[0]).endsWith(MOVED_FILE)) await take(() => beforeRemoval, () => (beforeRemoval = null))?.(String(args[0]));
      const lock = /\.lock[\\/]\d+-[0-9a-f]{32}$/u.test(String(args[0]));
      injected("unlink", lock ? join(String(args[0]), "..") : args[0]);
      return original.unlink(...args);
    }) as typeof original.unlink,
    rmdir: (async (...args: Parameters<typeof original.rmdir>) => {
      if (String(args[0]).endsWith(".lock")) take(() => beforeReleaseDirectory, () => (beforeReleaseDirectory = null))?.();
      return original.rmdir(...args);
    }) as typeof original.rmdir,
  };
});

const { parseSeedVaultBackup, serializeSeedVaultBackup } = await import("../src/backup.js");
const { SEED_VAULT_DB_NAME, SEED_VAULT_STORE_NAME } = await import("../src/constants.js");
const { parseJsonStrict } = await import("../src/json.js");
const { createFileStore } = await import("../src/stores/file.js");
const { createIndexedDbStore } = await import("../src/stores/indexeddb.js");
const { createMemoryStore } = await import("../src/stores/memory.js");

const tempDir = () => mkdtempSync(join(tmpdir(), "network-wallet-core-"));
const fixture = JSON.parse(readFileSync(new URL("./fixtures/backup-v1.json", import.meta.url), "utf8")) as { container: Record<string, unknown> };
const container = fixture.container as never;
const other = { ...fixture.container, salt: "AAAAAAAAAAAAAAAAAAAAAA==" } as never;
const addressOf = (fill: number) => Wallet.fromEntropy(new Uint8Array(16).fill(fill), { algorithm: ECDSA.ed25519 }).classicAddress;
const A = addressOf(71);
const B = addressOf(72);
const C = addressOf(73);
const untyped = <T>(value: unknown) => value as T;

const longAgo = () => new Date(Date.now() - 20_000);
const ownerMarker = (path: string) => join(`${path}.lock`, readdirSync(`${path}.lock`)[0]!);
const ageLock = (path: string) => utimesSync(ownerMarker(path), longAgo(), longAgo());
const onlyPosix = process.platform === "win32";

afterEach(() => {
  faults = [];
  beforeSwap = null;
  beforeBreak = null;
  beforeReleaseDirectory = null;
  onEvict = null;
  beforeRemoval = null;
  afterSizeCheck = null;
  afterLook = null;
  seen.bytesRead = 0;
  seen.sizeChecks = 0;
  vi.useRealTimers();
});

describe("strict JSON", () => {
  it("parses what JSON.parse parses when no key repeats", () => {
    const texts = [
      "{}",
      "[]",
      '"a:b"',
      '{"a":1,"b":{"a":1},"c":[{"a":1},{"a":2}]}',
      '{"a":"{\\"a\\":1,\\"a\\":2}","b":"x\\":","c":"\\\\"}',
      '{ "a" : [ "b" , "c:" ] , "d" :\n{"e"\t:\r\n null} }',
      '\uFEFF{"a":1}',
      '{"__proto__":1,"constructor":2,"a":{"__proto__":3}}',
      '{"\\u0061":1,"b":2}',
      '{"":1," ":2}',
    ];
    for (const text of texts) expect(parseJsonStrict(text)).toEqual(JSON.parse(text.replace(/^\uFEFF/u, "")));
  });

  it("refuses a repeated key at any depth, also when one spelling is escaped", () => {
    const texts = [
      '{"a":1,"a":2}',
      '{"a":1,"b":2,"a":1}',
      '{"x":{"a":1,"a":2}}',
      '{"x":[1,{"a":[],"a":{}}]}',
      '{"a":1,"\\u0061":2}',
      '{"__proto__":1,"__proto__":2}',
      '{"":1,"":2}',
      '{"a" :1, "a"\n:2}',
    ];
    for (const text of texts) {
      expect(() => JSON.parse(text) as unknown).not.toThrow();
      expect(() => parseJsonStrict(text)).toThrow(SyntaxError);
    }
    expect(() => parseJsonStrict("{")).toThrow(SyntaxError);
  });
});

describe("a vault file with a repeated key", () => {
  const file = (records: string) => `{"format":"xrpl-seed-vault-file","version":1,${records}}`;
  const entry = (address: string, value: unknown = fixture.container) => `${JSON.stringify(address)}:${JSON.stringify(value)}`;
  const cases: Array<[string, string]> = [
    ["two records blocks", file(`"records":{${entry(B)}},"records":{${entry(A)}}`)],
    ["one address twice", file(`"records":{${entry(A)},${entry(A, other)}}`)],
    ["one address twice, once escaped", file(`"records":{${entry(A)},"\\u0072${A.slice(1)}":${JSON.stringify(other)}}`)],
    ["the format twice", `{"format":"something-else","format":"xrpl-seed-vault-file","version":1,"records":{${entry(A)}}}`],
    ["a container field twice", file(`"records":{"${A}":${JSON.stringify(fixture.container).replace(/^\{/u, '{"salt":"AAAAAAAAAAAAAAAAAAAAAA==",')}}`)],
  ];

  it.each(cases)("%s: every operation fails and the file is left as it is", async (_name, text) => {
    const path = join(tempDir(), "vault.json");
    writeFileSync(path, text);
    const store = createFileStore(path);
    const calls = [
      () => store.listAddresses(),
      () => store.get(A),
      () => store.add({ address: C, container }),
      () => store.overwrite({ address: A, container }),
      () => store.replace(A, container, other),
      () => store.remove(A),
    ];
    for (const call of calls) await expect(call()).rejects.toMatchObject({ code: "invalid-container" });
    expect(readFileSync(path, "utf8")).toBe(text);
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
  });

  it("a backup with a repeated key is refused, an ordinary one is not", () => {
    const text = serializeSeedVaultBackup(A, container);
    expect(parseSeedVaultBackup(text).address).toBe(A);
    const twice = text.replace('"address"', `"address":${JSON.stringify(B)},"address"`);
    expect((JSON.parse(twice) as { address: string }).address).toBe(A);
    expect(() => parseSeedVaultBackup(twice)).toThrowError(expect.objectContaining({ code: "invalid-container" }));
  });
});

describe("file store lock under interference", () => {
  it("removes its lock although the first attempts are refused, so the next write does not wait", async () => {
    for (const code of ["EPERM", "EBUSY", "EACCES"]) {
      const path = join(tempDir(), "vault.json");
      const store = createFileStore(path);
      faults = [{ fn: "unlink", code, times: 2 }];
      await store.add({ address: A, container });
      expect(faults[0]!.times).toBe(0);
      expect(existsSync(`${path}.lock`)).toBe(false);
      const started = Date.now();
      await store.add({ address: B, container });
      expect(Date.now() - started).toBeLessThan(5_000);
      await expect(store.listAddresses()).resolves.toEqual([A, B].sort());
    }
  });

  it("keeps a new owner's directory when the previous holder finishes releasing", async () => {
    const path = join(tempDir(), "vault.json");
    const lock = `${path}.lock`;
    const nextOwner = `2-${"a".repeat(32)}`;
    beforeReleaseDirectory = () => {
      // The previous owner removed its marker and another writer took the lock.
      rmdirSync(lock);
      const ready = `${path}.ready`;
      mkdirSync(ready);
      writeFileSync(join(ready, nextOwner), "");
      renameSync(ready, lock);
    };

    await createFileStore(path).add({ address: A, container });
    expect(readdirSync(lock)).toEqual([nextOwner]);
  });

  it("gives up on a lock it may never create after a short time, not after the whole lock wait", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    faults = [{ fn: "rename", code: "EPERM", times: Number.MAX_SAFE_INTEGER }];
    const started = Date.now();
    await expect(store.add({ address: A, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    expect(Date.now() - started).toBeLessThan(12_000);
    faults = [];
    await expect(store.add({ address: A, container })).resolves.toBeUndefined();
  });

  it("still waits out a refusal that passes", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    // Windows only: elsewhere a refused create is final.
    faults = process.platform === "win32" ? [{ fn: "rename", code: "EPERM", times: 3 }] : [];
    await expect(store.add({ address: A, container })).resolves.toBeUndefined();
    await expect(store.listAddresses()).resolves.toEqual([A]);
  });

  it("creates no folders for an operation that cannot add anything", async () => {
    const root = tempDir();
    const store = createFileStore(join(root, "typo", "deeper", "vault.json"));
    await expect(store.remove(A)).rejects.toMatchObject({ code: "not-found" });
    await expect(store.replace(A, container, other)).rejects.toMatchObject({ code: "not-found" });
    await expect(store.get(A)).resolves.toBeNull();
    await expect(store.listAddresses()).resolves.toEqual([]);
    expect(readdirSync(root)).toEqual([]);
    await store.add({ address: A, container });
    expect(readdirSync(join(root, "typo", "deeper"))).toEqual(["vault.json"]);
    await expect(store.remove(A)).resolves.toBeUndefined();
  });
});

describe("file store: a writer whose lock was broken", () => {
  /** The folder a writer keeps its temporary file in, with that file, as a crashed writer leaves it. */
  const leftoverOf = (directory: string, name: string) => {
    mkdirSync(join(directory, name));
    writeFileSync(join(directory, name, "next"), "x");
  };

  it("does not replace the vault when it stalled after its last check", async () => {
    const path = join(tempDir(), "vault.json");
    const first = createFileStore(path);
    // A second store object stands for another process: it has its own queue.
    const second = createFileStore(path);
    await first.add({ address: A, container });
    let other: Promise<string> | null = null;
    beforeSwap = async () => {
      // The first writer has passed its last check. It now stalls for longer
      // than the stale limit, without refreshing its lock.
      ageLock(path);
      other = second.add({ address: C, container }).then(() => "stored", (error: { code: string }) => error.code);
      await other;
    };
    await expect(first.add({ address: B, container })).rejects.toMatchObject({ code: "conflict" });
    await expect(other).resolves.toBe("stored");
    // What the second writer was told is stored is there.
    await expect(first.listAddresses()).resolves.toEqual([A, C].sort());
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
    // The first writer retries, as for any conflict, and both records are kept.
    await first.add({ address: B, container });
    await expect(second.listAddresses()).resolves.toEqual([A, B, C].sort());
  });

  it("loses nothing when it wakes up while the writer that took over is at work", async () => {
    // The late writer goes on at the moment the other one moves its folder:
    // the rename over the vault and the rename of the folder run against
    // each other. Whichever comes first, every change that was reported as
    // stored must be in the vault.
    for (let round = 0; round < 40; round += 1) {
      const path = join(tempDir(), "vault.json");
      const first = createFileStore(path);
      const second = createFileStore(path);
      await first.add({ address: A, container });
      let other: Promise<string> | null = null;
      beforeSwap = () =>
        new Promise<void>((resume) => {
          ageLock(path);
          // A few turns of the event loop earlier or later, round by round.
          onEvict = () => {
            let turns = round % 4;
            const step = () => (turns-- > 0 ? setImmediate(step) : resume());
            step();
          };
          other = second.add({ address: C, container }).then(() => "stored", (error: { code: string }) => error.code);
        });
      const late = await first.add({ address: B, container }).then(() => "stored", (error: { code: string }) => error.code);
      expect(await other).toBe("stored");
      expect(["stored", "conflict"]).toContain(late);
      const expected = late === "stored" ? [A, B, C] : [A, C];
      await expect(createFileStore(path).listAddresses()).resolves.toEqual(expected.sort());
      expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
    }
  });

  it("sees a lock that is taken over while it compares the file", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    const before = readFileSync(path, "utf8");
    seen.sizeChecks = 0;
    // The file is read twice in a write: when it is loaded and in the last check.
    const onSecondRead = () => {
      if (seen.sizeChecks < 2) afterSizeCheck = onSecondRead;
      else {
        rmSync(ownerMarker(path));
        writeFileSync(join(`${path}.lock`, `2-${"a".repeat(32)}`), "");
      }
    };
    afterSizeCheck = onSecondRead;
    await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "conflict" });
    expect(readFileSync(path, "utf8")).toBe(before);
    expect(readdirSync(`${path}.lock`)).toEqual([`2-${"a".repeat(32)}`]);
  });

  it("refuses to write while the folder of another writer cannot be moved", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    const before = readFileSync(path, "utf8");
    leftoverOf(directory, "vault.json.0123456789ab.tmp");
    faults = [{ fn: "rename", on: ".tmp", code: "EACCES", times: Number.MAX_SAFE_INTEGER }];
    await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    expect(readFileSync(path, "utf8")).toBe(before);
    expect(existsSync(`${path}.lock`)).toBe(false);
    await expect(store.listAddresses()).resolves.toEqual([A]);
    // Windows refuses for as long as a file in the folder is open; that is waited out.
    faults = process.platform === "win32" ? [{ fn: "rename", on: ".tmp", code: "EBUSY", times: 2 }] : [];
    await store.add({ address: B, container });
    expect(readdirSync(directory)).toEqual(["vault.json"]);
  }, 30_000);

  it("refuses to write when a leftover cannot be looked at", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    leftoverOf(directory, "vault.json.0123456789ab.tmp");
    // The name is listed, and the look at it fails: it may be the folder of a writer.
    faults = [{ fn: "lstat", on: ".tmp", code: "EIO", times: 1 }];
    await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    expect(faults[0]!.times).toBe(0);
    await expect(store.listAddresses()).resolves.toEqual([A]);
    await store.add({ address: B, container });
    expect(readdirSync(directory)).toEqual(["vault.json"]);
  });

  it("refuses to write when the directory cannot be listed, and still reads", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    faults = [{ fn: "readdir", code: "EACCES", times: 3 }];
    await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(store.remove(A)).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(store.replace(A, container, other)).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(store.get(A)).resolves.toEqual({ address: A, container });
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
    await store.add({ address: B, container });
  });

  it("moves a folder made under another spelling of the vault's name", async () => {
    // A file system that ignores letter case lets a second process open the vault as "Vault.JSON".
    const directory = tempDir();
    const path = join(directory, "vault.json");
    for (const name of ["Vault.JSON.0123456789ab.tmp", "VAULT.json.ba9876543210.tmp"]) leftoverOf(directory, name);
    await createFileStore(path).add({ address: A, container });
    expect(readdirSync(directory)).toEqual(["vault.json"]);
  });

  it.each([
    // Lower case writes the sigma at the end of a word differently; the file system sees one name.
    ["a capital sigma at the end", "VAULT\u03a3", "vault\u03c3"],
    ["the same the other way round", "vault\u03c3", "VAULT\u03a3"],
    // Upper case writes the small sharp s as two letters and keeps the capital one; lower case has one for both.
    ["a capital sharp s", "STRA\u1e9eE.json", "stra\u00dfe.json"],
    // One letter with an accent, or a letter followed by a combining accent.
    ["another Unicode composition", "caf\u00e9.json", "cafe\u0301.json"],
  ])("moves a folder made under another spelling: %s", async (_name, own, theirs) => {
    const directory = tempDir();
    leftoverOf(directory, `${theirs}.0123456789ab.tmp`);
    await createFileStore(join(directory, own)).add({ address: A, container });
    expect(readdirSync(directory)).toEqual([own]);
  });

  it("reads the vault only after the file of the late writer is out of its moved folder", async () => {
    // Off Windows a rename that was under way when the folder moved still lands, from inside the
    // moved folder. Here it lands a moment later; the writer that took over has to see its change.
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    // What the late writer is about to put in place: the vault with one more record.
    const latePath = join(tempDir(), "vault.json");
    const late = createFileStore(latePath);
    await late.add({ address: A, container });
    await late.add({ address: C, container });
    mkdirSync(join(directory, "vault.json.0123456789ab.tmp"));
    writeFileSync(join(directory, "vault.json.0123456789ab.tmp", "next"), readFileSync(latePath));
    beforeRemoval = async (file) => {
      await new Promise((resolve) => setTimeout(resolve, 100));
      renameSync(file, path);
    };
    await store.add({ address: B, container });
    expect(beforeRemoval).toBeNull();
    expect(await store.listAddresses()).toEqual([A, B, C].sort());
    expect(readdirSync(directory)).toEqual(["vault.json"]);
  });

  it("refuses to write when the file of another writer cannot be removed from its moved folder", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    const before = readFileSync(path, "utf8");
    leftoverOf(directory, "vault.json.0123456789ab.tmp");
    faults = [{ fn: "unlink", on: MOVED_FILE, code: "EACCES", times: 1 }];
    if (process.platform === "win32") {
      // Windows: the folder could be renamed, so no rename of the file is under way.
      await store.add({ address: B, container });
    } else {
      await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
      expect(readFileSync(path, "utf8")).toBe(before);
      expect(existsSync(`${path}.lock`)).toBe(false);
      await store.add({ address: B, container });
    }
    expect(faults[0]!.times).toBe(0);
    expect(await store.listAddresses()).toEqual([A, B].sort());
  });

  it("refuses to write a vault whose name leaves no room for the names next to it", async () => {
    // 236 characters and the 19 the store adds are the 255 a file name may have.
    const directory = tempDir();
    const fits = `${"v".repeat(231)}.json`;
    await createFileStore(join(directory, fits)).add({ address: A, container });
    expect(readdirSync(directory)).toEqual([fits]);
    const tooLong = `${"w".repeat(232)}.json`;
    const store = createFileStore(join(directory, tooLong));
    await expect(store.add({ address: A, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(store.remove(A)).rejects.toMatchObject({ code: "storage-unavailable" });
    await expect(store.listAddresses()).resolves.toEqual([]);
    expect(readdirSync(directory)).toEqual([fits]);
  });

  it("reports a folder it cannot make as a storage failure, not as a conflict", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    faults = [{ fn: "mkdir", on: ".tmp", code: "ENOENT", times: 1 }];
    await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    expect(faults[0]!.times).toBe(0);
    await store.add({ address: B, container });
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
  });

  it("leaves alone what is not a folder of a writer of this vault", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    const files = ["vault.json.tmp", "vault.json.notes.tmp", "vault.json.0123456789AB.tmp", "vault.json.0123456789ab.tmp.bak"];
    for (const name of files) writeFileSync(join(directory, name), "x");
    // A temporary file as versions before 1.0.2 made it, whose writer may still be at work.
    writeFileSync(join(directory, "vault.json.ba9876543210.tmp"), "x");
    // Folders of a writer of another vault, and folders that only look alike.
    for (const name of ["other.json.0123456789ab.tmp", "vault.json.0123456789AB.tmp.d", "vault.json.notes.tmp.d"]) leftoverOf(directory, name);
    await createFileStore(path).add({ address: A, container });
    expect(readdirSync(directory).sort()).toEqual(
      ["vault.json", "vault.json.ba9876543210.tmp", "other.json.0123456789ab.tmp", "vault.json.0123456789AB.tmp.d", "vault.json.notes.tmp.d", ...files].sort(),
    );
    expect(readFileSync(join(directory, "other.json.0123456789ab.tmp", "next"), "utf8")).toBe("x");
  });

  it("never removes a file that is not a writer's from a folder under such a name", async () => {
    const directory = tempDir();
    const path = join(directory, "vault.json");
    mkdirSync(join(directory, "vault.json.0123456789ab.tmp"));
    writeFileSync(join(directory, "vault.json.0123456789ab.tmp", "keep.txt"), "mine");
    await createFileStore(path).add({ address: A, container });
    // The folder was moved, as any folder under that name is, and kept with what is in it.
    const moved = readdirSync(directory).filter((name) => name !== "vault.json");
    expect(moved).toHaveLength(1);
    expect(moved[0]).toMatch(/^vault\.json\.[0-9a-f]{12}\.stale$/u);
    expect(readFileSync(join(directory, moved[0]!, "keep.txt"), "utf8")).toBe("mine");
  });
});

describe("file store: a lock moved aside by mistake", () => {
  it("is not put back", async () => {
    const path = join(tempDir(), "vault.json");
    writeFileSync(`${path}.lock`, "1:crashed");
    utimesSync(`${path}.lock`, longAgo(), longAgo());
    // Another waiter broke the stale lock first and took a fresh one: that one is moved.
    beforeBreak = () => writeFileSync(`${path}.lock`, "2:alive");
    const store = createFileStore(path);
    let lockDuringWrite: string | null = null;
    beforeSwap = async () => {
      lockDuringWrite = readdirSync(`${path}.lock`)[0]!;
    };
    const started = Date.now();
    await store.add({ address: A, container });
    // The writer went on under a lock of its own, at once: a lock that had
    // been put back would have kept it waiting until that lock was stale.
    expect(lockDuringWrite).toMatch(new RegExp(`^${process.pid}-[0-9a-f]{32}$`, "u"));
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
  });

  it("costs its holder a conflict, and no record", async () => {
    const path = join(tempDir(), "vault.json");
    const first = createFileStore(path);
    const second = createFileStore(path);
    await first.add({ address: A, container });
    let other: Promise<string> | null = null;
    beforeSwap = async () => {
      // The first writer holds a fresh lock and has passed its last check.
      // A waiter that took the lock for a stale one moves it and writes.
      rmSync(ownerMarker(path));
      rmdirSync(`${path}.lock`);
      other = second.add({ address: C, container }).then(() => "stored", (error: { code: string }) => error.code);
      await other;
    };
    await expect(first.add({ address: B, container })).rejects.toMatchObject({ code: "conflict" });
    await expect(other).resolves.toBe("stored");
    await expect(first.listAddresses()).resolves.toEqual([A, C].sort());
    expect(readdirSync(join(path, ".."))).toEqual(["vault.json"]);
  });
});

describe("file store: reading stays within its limits", () => {
  const LIMIT = 4 * 1024 * 1024;

  it("stops reading a vault file that grows after its size was checked", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    const grow = () => appendFileSync(path, " ".repeat(3 * LIMIT));
    for (const call of [() => store.get(A), () => store.listAddresses(), () => store.add({ address: B, container })]) {
      afterSizeCheck = grow;
      seen.bytesRead = 0;
      await expect(call()).rejects.toMatchObject({ code: "invalid-container" });
      expect(seen.bytesRead).toBeGreaterThan(LIMIT);
      expect(seen.bytesRead).toBeLessThanOrEqual(LIMIT + 1);
      writeFileSync(path, readFileSync(path, "utf8").trimEnd());
    }
    await expect(store.listAddresses()).resolves.toEqual([A]);
  });

  it("reads a file of exactly the size limit and refuses one byte more", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    const text = readFileSync(path, "utf8");
    writeFileSync(path, text + " ".repeat(LIMIT - text.length));
    await expect(store.listAddresses()).resolves.toEqual([A]);
    appendFileSync(path, " ");
    await expect(store.listAddresses()).rejects.toMatchObject({ code: "invalid-container" });
  });

  it.skipIf(onlyPosix)("refuses a FIFO at the lock path at once", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    execFileSync("mkfifo", [`${path}.lock`]);
    try {
      const started = Date.now();
      await expect(store.add({ address: B, container })).rejects.toMatchObject({ code: "storage-unavailable" });
      await expect(store.remove(A)).rejects.toMatchObject({ code: "storage-unavailable" });
      expect(Date.now() - started).toBeLessThan(5_000);
      await expect(store.listAddresses()).resolves.toEqual([A]);
    } finally {
      // Lets go of a reader that waits on the FIFO, so a failure here cannot hang the run.
      closeSync(openSync(`${path}.lock`, fsConstants.O_RDWR | fsConstants.O_NONBLOCK));
    }
  });

  it.skipIf(onlyPosix)("refuses a FIFO that takes the place of the vault after it was looked at", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    await store.add({ address: A, container });
    afterLook = () => {
      rmSync(path);
      execFileSync("mkfifo", [path]);
    };
    try {
      const started = Date.now();
      await expect(store.listAddresses()).rejects.toMatchObject({ code: "storage-unavailable" });
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      closeSync(openSync(path, fsConstants.O_RDWR | fsConstants.O_NONBLOCK));
    }
  });

  it.skipIf(onlyPosix)("refuses a FIFO at the vault path at once", async () => {
    const path = join(tempDir(), "vault.json");
    execFileSync("mkfifo", [path]);
    try {
      const store = createFileStore(path);
      await expect(store.listAddresses()).rejects.toMatchObject({ code: "storage-unavailable" });
      await expect(store.add({ address: A, container })).rejects.toMatchObject({ code: "storage-unavailable" });
    } finally {
      closeSync(openSync(path, fsConstants.O_RDWR | fsConstants.O_NONBLOCK));
    }
  });
});

describe("memory store add", () => {
  it("checks the record before it looks for the address, like the other stores", async () => {
    const factory = new IDBFactory();
    const stores = [createMemoryStore(), createIndexedDbStore(() => factory), createFileStore(join(tempDir(), "vault.json"))];
    for (const store of stores) {
      await store.add({ address: A, container });
      await expect(store.add({ address: A, container: untyped({ ...fixture.container, salt: 5 }) })).rejects.toMatchObject({ code: "invalid-container" });
      await expect(store.add({ address: A, container })).rejects.toMatchObject({ code: "exists" });
    }
  });

  it("reads the address once, so add can never replace a record", async () => {
    const factory = new IDBFactory();
    const stores = [createMemoryStore(), createIndexedDbStore(() => factory), createFileStore(join(tempDir(), "vault.json"))];
    for (const store of stores) {
      await store.add({ address: A, container });
      let reads = 0;
      const shifting = {
        container: other,
        get address() {
          reads += 1;
          return reads === 1 ? B : A;
        },
      };
      await store.add(untyped(shifting));
      expect(reads).toBe(1);
      await expect(store.listAddresses()).resolves.toEqual([A, B].sort());
      await expect(store.get(A)).resolves.toEqual({ address: A, container });
    }
  });
});

describe("indexeddb store open", () => {
  it("fails after a bounded wait when the open request never answers, and closes a late connection", async () => {
    vi.useFakeTimers();
    const closed: string[] = [];
    const request: { onsuccess?: () => void; result?: unknown } = {};
    const store = createIndexedDbStore(() => ({ open: () => request }));
    const pending = store.listAddresses();
    const outcome = pending.then(() => "resolved", (error: { code?: string }) => error.code);
    await vi.advanceTimersByTimeAsync(14_000);
    await expect(Promise.race([outcome, Promise.resolve("pending")])).resolves.toBe("pending");
    await vi.advanceTimersByTimeAsync(2_000);
    await expect(outcome).resolves.toBe("storage-unavailable");
    request.result = { close: () => closed.push("closed") };
    request.onsuccess?.();
    expect(closed).toEqual(["closed"]);
  });

  it("answers at once when the request does, and leaves no timer behind", async () => {
    vi.useFakeTimers();
    const factory = new IDBFactory();
    const store = createIndexedDbStore(() => factory);
    const listed = store.listAddresses();
    await vi.advanceTimersByTimeAsync(50);
    await expect(listed).resolves.toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("closes every connection to a database it cannot use", async () => {
    const factory = new IDBFactory();
    await new Promise<void>((resolve) => {
      const made = factory.open(SEED_VAULT_DB_NAME, 1);
      made.onsuccess = () => {
        made.result.close();
        resolve();
      };
    });
    let opened = 0;
    let closed = 0;
    const counting = {
      open: (name: string, version?: number) => {
        const request = factory.open(name, version);
        request.addEventListener("success", () => {
          opened += 1;
          const connection = request.result;
          const close = connection.close.bind(connection);
          connection.close = () => {
            closed += 1;
            close();
          };
        });
        return request;
      },
    };
    const store = createIndexedDbStore(() => counting);
    for (let round = 0; round < 5; round += 1) {
      await expect(store.listAddresses()).rejects.toMatchObject({ code: "storage-unavailable" });
    }
    expect(opened).toBeGreaterThan(0);
    expect(closed).toBe(opened);
    expect(SEED_VAULT_STORE_NAME).toBeTypeOf("string");
  });
});
