// Stores under damage and interference: a vault file with repeated keys, a
// lock another program holds open, a browser database that never answers.
// Only throwaway keys.
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { IDBFactory } from "fake-indexeddb";
import { ECDSA, Wallet } from "xrpl";
import { afterEach, describe, expect, it, vi } from "vitest";

/** Errors to throw from fs calls on the lock file, consumed in order: [function, code, times]. */
let faults: Array<{ fn: "open" | "rm"; code: string; times: number }> = [];

vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  const injected = (fn: "open" | "rm", target: unknown, flags?: unknown) => {
    if (!String(target).endsWith(".lock") || (fn === "open" && flags !== "wx")) return;
    const fault = faults.find((item) => item.fn === fn && item.times > 0);
    if (!fault) return;
    fault.times -= 1;
    throw Object.assign(new Error(`${fault.code}: injected`), { code: fault.code });
  };
  return {
    ...original,
    open: (async (...args: Parameters<typeof original.open>) => {
      injected("open", args[0], args[1]);
      return original.open(...args);
    }) as typeof original.open,
    rm: (async (...args: Parameters<typeof original.rm>) => {
      injected("rm", args[0]);
      return original.rm(...args);
    }) as typeof original.rm,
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

afterEach(() => {
  faults = [];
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
      faults = [{ fn: "rm", code, times: 2 }];
      await store.add({ address: A, container });
      expect(faults[0]!.times).toBe(0);
      expect(existsSync(`${path}.lock`)).toBe(false);
      const started = Date.now();
      await store.add({ address: B, container });
      expect(Date.now() - started).toBeLessThan(5_000);
      await expect(store.listAddresses()).resolves.toEqual([A, B].sort());
    }
  });

  it("gives up on a lock it may never create after a short time, not after the whole lock wait", async () => {
    const path = join(tempDir(), "vault.json");
    const store = createFileStore(path);
    faults = [{ fn: "open", code: "EPERM", times: Number.MAX_SAFE_INTEGER }];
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
    faults = process.platform === "win32" ? [{ fn: "open", code: "EPERM", times: 3 }] : [];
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
