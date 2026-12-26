// The file helpers shared by the CLI and the file store: a read that stops
// at its limit, and a new file that exists only when it is complete.
import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

/** What the mocked file system does wrong: a write that stops half way, no hard links, a file that appears in between. */
const faults = { failWrites: 0, failSync: false, noLinks: false, nameTooLong: false, beforeFallback: null as (() => void) | null };
const calls = { created: [] as string[] };

vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...original,
    link: (async (...args: Parameters<typeof original.link>) => {
      if (faults.noLinks) {
        const hook = faults.beforeFallback;
        faults.beforeFallback = null;
        hook?.();
        throw Object.assign(new Error("EPERM: operation not permitted, link"), { code: "EPERM" });
      }
      return original.link(...args);
    }) as typeof original.link,
    open: (async (...args: Parameters<typeof original.open>) => {
      if (faults.nameTooLong && args[1] === "wx" && String(args[0]).endsWith(".tmp")) {
        throw Object.assign(new Error("ENAMETOOLONG: name too long, open"), { code: "ENAMETOOLONG" });
      }
      const handle = await original.open(...args);
      if (args[1] !== "wx") return handle;
      calls.created.push(String(args[0]));
      const order = calls.created.length;
      const writeFile = handle.writeFile.bind(handle);
      const sync = handle.sync.bind(handle);
      handle.writeFile = (async (data: string, options: "utf8") => {
        // failWrites names the created file whose write fails: the first, or the second.
        if (faults.failWrites !== order) return writeFile(data, options);
        await writeFile(data.slice(0, Math.floor(data.length / 2)), options);
        throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
      }) as typeof handle.writeFile;
      handle.sync = async () => {
        if (faults.failSync) throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
        return sync();
      };
      return handle;
    }) as typeof original.open,
  };
});

const { open } = await import("node:fs/promises");
const { READ_FLAGS, readAtMost, writeNewFile } = await import("../src/node-files.js");

const tempDir = () => mkdtempSync(join(tmpdir(), "network-wallet-core-files-"));
const TEXT = `${JSON.stringify({ sample: "x".repeat(400) })}\n`;

afterEach(() => {
  faults.failWrites = 0;
  faults.failSync = false;
  faults.noLinks = false;
  faults.nameTooLong = false;
  faults.beforeFallback = null;
  calls.created = [];
});

describe("readAtMost", () => {
  const LIMIT = 1_000;
  const read = async (path: string, sizeHint?: number, between?: () => void) => {
    const handle = await open(path, READ_FLAGS);
    try {
      const size = sizeHint ?? (await handle.stat()).size;
      between?.();
      let most = 0;
      const plain = handle.read.bind(handle) as (...given: unknown[]) => Promise<{ bytesRead: number }>;
      handle.read = (async (...given: unknown[]) => {
        const result = await plain(...given);
        most += result.bytesRead;
        return result;
      }) as typeof handle.read;
      const bytes = await readAtMost(handle, LIMIT, size);
      return { bytes, most };
    } finally {
      await handle.close();
    }
  };
  const fileOf = (length: number) => {
    const path = join(tempDir(), "file");
    writeFileSync(path, Buffer.alloc(length, 0x61));
    return path;
  };

  it("returns the whole file up to the limit and nothing above it", async () => {
    for (const length of [0, 1, LIMIT - 1, LIMIT]) {
      const { bytes } = await read(fileOf(length));
      expect(bytes?.length).toBe(length);
      expect(bytes?.every((byte) => byte === 0x61)).toBe(true);
    }
    expect((await read(fileOf(LIMIT + 1))).bytes).toBeNull();
    expect((await read(fileOf(LIMIT * 300))).bytes).toBeNull();
  });

  it("stops one byte past the limit when the file grows after its size was read", async () => {
    const path = fileOf(10);
    const { bytes, most } = await read(path, undefined, () => appendFileSync(path, Buffer.alloc(LIMIT * 300, 0x62)));
    expect(bytes).toBeNull();
    expect(most).toBe(LIMIT + 1);
  });

  it("does not trust a reported size of zero", async () => {
    // Some files (procfs) report no size at all.
    const small = await read(fileOf(LIMIT), 0);
    expect(small.bytes?.length).toBe(LIMIT);
    const large = await read(fileOf(LIMIT * 300), 0);
    expect(large.bytes).toBeNull();
    expect(large.most).toBe(LIMIT + 1);
  });

  it("returns what is there when the file got shorter", async () => {
    const path = fileOf(500);
    const { bytes } = await read(path, undefined, () => truncateSync(path, 20));
    expect(bytes?.length).toBe(20);
  });

  it("reads a file that is longer than one chunk", async () => {
    const path = join(tempDir(), "file");
    const content = Buffer.from(Array.from({ length: 300_000 }, (_, index) => 0x30 + (index % 10)));
    writeFileSync(path, content);
    const handle = await open(path, READ_FLAGS);
    try {
      // A size of zero makes every read after the first a chunk read.
      expect((await readAtMost(handle, 400_000, 0))?.equals(content)).toBe(true);
    } finally {
      await handle.close();
    }
  });

  it.skipIf(process.platform === "win32")("opens a FIFO without waiting for a writer", async () => {
    const path = join(tempDir(), "fifo");
    execFileSync("mkfifo", [path]);
    const handle = await open(path, READ_FLAGS);
    try {
      expect((await handle.stat()).isFile()).toBe(false);
    } finally {
      await handle.close();
    }
  });
});

describe("writeNewFile", () => {
  const target = () => join(tempDir(), "backup.json");
  const names = (path: string) => readdirSync(join(path, ".."));

  it("writes the file under its name once it is complete", async () => {
    const path = target();
    await writeNewFile(path, TEXT);
    expect(readFileSync(path, "utf8")).toBe(TEXT);
    expect(names(path)).toEqual(["backup.json"]);
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
    // The text went to another name first.
    expect(calls.created).toHaveLength(1);
    expect(calls.created[0]).toMatch(/backup\.json\.[0-9a-f]{12}\.tmp$/u);
  });

  it("never replaces a file", async () => {
    const path = target();
    writeFileSync(path, "mine");
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "EEXIST" });
    expect(readFileSync(path, "utf8")).toBe("mine");
    expect(names(path)).toEqual(["backup.json"]);
  });

  it.skipIf(process.platform === "win32")("never writes through a symlink", async () => {
    const path = target();
    const elsewhere = join(path, "..", "elsewhere");
    symlinkSync(elsewhere, path);
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "EEXIST" });
    expect(existsSync(elsewhere)).toBe(false);
    faults.noLinks = true;
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "EEXIST" });
    expect(existsSync(elsewhere)).toBe(false);
    expect(names(path)).toEqual(["backup.json"]);
  });

  it("leaves nothing behind when the write stops half way", async () => {
    const path = target();
    faults.failWrites = 1;
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "ENOSPC" });
    expect(names(path)).toEqual([]);
    // The same name can be used again.
    await writeNewFile(path, TEXT);
    expect(readFileSync(path, "utf8")).toBe(TEXT);
  });

  it("leaves nothing behind when the file cannot be flushed", async () => {
    const path = target();
    faults.failSync = true;
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "EIO" });
    expect(names(path)).toEqual([]);
  });

  it("writes the file where hard links do not exist", async () => {
    const path = target();
    faults.noLinks = true;
    await writeNewFile(path, TEXT);
    expect(readFileSync(path, "utf8")).toBe(TEXT);
    expect(names(path)).toEqual(["backup.json"]);
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it("writes a file whose name leaves no room for the temporary name", async () => {
    const path = target();
    faults.nameTooLong = true;
    await writeNewFile(path, TEXT);
    expect(readFileSync(path, "utf8")).toBe(TEXT);
    expect(names(path)).toEqual(["backup.json"]);
    // Still never replaces a file, and still leaves nothing incomplete.
    await expect(writeNewFile(path, "other")).rejects.toMatchObject({ code: "EEXIST" });
    expect(readFileSync(path, "utf8")).toBe(TEXT);
    const second = target();
    calls.created = [];
    faults.failWrites = 1;
    await expect(writeNewFile(second, TEXT)).rejects.toMatchObject({ code: "ENOSPC" });
    expect(names(second)).toEqual([]);
  });

  it("writes a file under a name of 245 characters, with no temporary file", async () => {
    // 245 and the 17 of a temporary name are more than the 255 a file name may have.
    // Windows reports such a temporary name as a missing file, so nothing is injected here.
    const directory = tempDir();
    const name = `${"b".repeat(240)}.json`;
    calls.created = [];
    await writeNewFile(join(directory, name), TEXT);
    expect(readdirSync(directory)).toEqual([name]);
    expect(readFileSync(join(directory, name), "utf8")).toBe(TEXT);
    expect(calls.created).toHaveLength(1);
    await expect(writeNewFile(join(directory, name), "other")).rejects.toMatchObject({ code: "EEXIST" });
    // A name of 238 characters still leaves room for the temporary name.
    const shorter = `${"c".repeat(233)}.json`;
    calls.created = [];
    await writeNewFile(join(directory, shorter), TEXT);
    expect(calls.created).toHaveLength(1);
    expect(calls.created[0]).toMatch(/\.[0-9a-f]{12}\.tmp$/u);
    expect(readdirSync(directory).sort()).toEqual([name, shorter].sort());
  });

  it("removes its own incomplete file where hard links do not exist", async () => {
    const path = target();
    faults.noLinks = true;
    faults.failWrites = 2;
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "ENOSPC" });
    expect(names(path)).toEqual([]);
  });

  it("keeps a file that appeared in between where hard links do not exist", async () => {
    const path = target();
    faults.noLinks = true;
    faults.beforeFallback = () => writeFileSync(path, "mine");
    await expect(writeNewFile(path, TEXT)).rejects.toMatchObject({ code: "EEXIST" });
    expect(readFileSync(path, "utf8")).toBe("mine");
    expect(names(path)).toEqual(["backup.json"]);
  });
});
