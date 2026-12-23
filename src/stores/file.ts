import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, link, lstat, mkdir, open, readdir, rename, rm, utimes } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";

import { SEED_VAULT_FILE_FORMAT, SEED_VAULT_FILE_VERSION, isClassicAddress } from "../constants.js";
import { isSameSeedVaultContainer, parseSeedVaultContainer, type SeedVaultContainer } from "../container.js";
import { SeedVaultError } from "../errors.js";
import { parseJsonStrict } from "../json.js";
import type { SeedVaultRecord, SeedVaultStore } from "../store.js";

interface VaultFile {
  format: typeof SEED_VAULT_FILE_FORMAT;
  version: typeof SEED_VAULT_FILE_VERSION;
  records: Record<string, SeedVaultContainer>;
}

/** Longer than LOCK_STALE_MS, so a crashed holder's lock is broken before a waiter gives up. */
const LOCK_TIMEOUT_MS = 20_000;
/** A live holder refreshes its lock every LOCK_HEARTBEAT_MS; one untouched this long is stale. */
const LOCK_STALE_MS = 15_000;
const LOCK_HEARTBEAT_MS = 2_000;
/** How long a writer keeps retrying the final rename while other programs hold the file open (Windows). */
const SWAP_TIMEOUT_MS = 5_000;
/** How long a refused lock create or lock removal is taken for a passing sharing violation (Windows), as for the swap. */
const LOCK_DENIED_MS = 5_000;
/** How long a waiter that was overtaken tries for the lock without pausing. */
const LOCK_HURRY_MS = 1_000;
const nextTurn = () => new Promise<void>((resolve) => setImmediate(resolve));
/** The process part of a lock token. */
const tokenOwner = (token: string) => token.slice(0, token.indexOf(":") + 1);
const LEFTOVER_AGE_MS = 60_000;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
/** A record is about 1 KiB at most in normal use; a larger file is not a vault file. */
const MAX_FILE_BYTES = 4 * 1024 * 1024;
/** A lock token is "<pid>:<32 hex>"; nothing longer is read from a lock file. */
const MAX_LOCK_BYTES = 128;
const READ_RETRIES = 5;
/** Windows: how long a reader stays out of a writer's way (see readVaultText). */
const READER_YIELD_MS = 15;
const READER_YIELD_ROUNDS = 8;
const isSharingViolation = (error: unknown) => {
  const code = (error as NodeJS.ErrnoException).code;
  return code === "EPERM" || code === "EACCES" || code === "EBUSY";
};

const parseFile = (text: string): Map<string, SeedVaultContainer> => {
  let parsed: unknown;
  try {
    // A repeated key (two "records" blocks, one address twice) is refused:
    // only the last would be read, and the next write would erase the other.
    parsed = parseJsonStrict(text);
  } catch {
    throw new SeedVaultError("invalid-container");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SeedVaultError("invalid-container");
  }
  const { format, version, records } = parsed as Record<string, unknown>;
  if (
    // Exactly these keys: a rewrite would otherwise silently drop the rest.
    Object.keys(parsed).sort().join() !== "format,records,version" ||
    format !== SEED_VAULT_FILE_FORMAT ||
    version !== SEED_VAULT_FILE_VERSION ||
    typeof records !== "object" ||
    records === null ||
    Array.isArray(records)
  ) {
    throw new SeedVaultError("invalid-container");
  }
  const result = new Map<string, SeedVaultContainer>();
  for (const [address, container] of Object.entries(records)) {
    if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
    result.set(address, parseSeedVaultContainer(container));
  }
  return result;
};

const serializeFile = (records: Map<string, SeedVaultContainer>): string => {
  const sorted = Object.fromEntries([...records.entries()].sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)));
  return `${JSON.stringify(
    { format: SEED_VAULT_FILE_FORMAT, version: SEED_VAULT_FILE_VERSION, records: sorted } satisfies VaultFile,
    null,
    2,
  )}\n`;
};

/**
 * Node store: one JSON file with the encrypted containers only.
 *
 * - Every change is written to a temporary file (mode 0600), fsynced and
 *   renamed over the old one (then the directory is fsynced on POSIX), so a
 *   crash leaves the old file or the new one.
 * - Every write holds a lock file (`<path>.lock`, created exclusively,
 *   holding a random token). The holder refreshes its mtime while it works;
 *   only a lock left untouched for LOCK_STALE_MS (a crashed holder) is
 *   broken, and only by moving it aside first; a waiter that finds it moved
 *   a live lock instead puts it back.
 * - Before replacing the file, a writer checks that the lock still holds
 *   its token and that the file is byte-for-byte what it loaded. If another
 *   writer got in (a broken lock, a paused process), the change fails with
 *   "conflict" instead of overwriting the other writer's records.
 * - A symlink or a non-regular file at `path` is refused.
 * - Reads take no lock (the rename is atomic) and create nothing.
 * - The file is read and checked as a whole: one unacceptable record makes
 *   every operation fail with "invalid-container" rather than be skipped.
 */
export const createFileStore = (file: string): SeedVaultStore => {
  if (typeof file !== "string" || file === "") throw new SeedVaultError("storage-unavailable");
  // Resolved once: a relative path must keep naming the same file when the process changes directory.
  const path = resolve(file);
  let queue: Promise<unknown> = Promise.resolve();
  const directory = dirname(path);
  const lockPath = `${path}.lock`;

  /** The file's text, or null when there is none. Refuses symlinks, non-files and oversized files. */
  const readVaultText = async (yieldToWriter = false): Promise<string | null> => {
    // Windows cannot rename over a file that is open, even for reading: a
    // reader that keeps polling would starve the writer. So a reader waits
    // briefly while a writer holds the lock (bounded: a stale lock must not
    // block reads).
    if (yieldToWriter && process.platform === "win32") {
      // Only for a lock a live writer could hold: a leftover one must not slow every read.
      const writerActive = () =>
        lstat(lockPath).then((info) => info.isFile() && Math.abs(Date.now() - info.mtimeMs) <= LOCK_STALE_MS, () => false);
      for (let round = 0; round < READER_YIELD_ROUNDS && (await writerActive()); round += 1) await sleep(READER_YIELD_MS);
    }
    for (let attempt = 0; ; attempt += 1) {
      try {
        // lstat for platforms without O_NOFOLLOW (Windows); the flag and the
        // fstat on the open handle close the gap between check and read.
        const link = await lstat(path);
        if (link.isSymbolicLink() || !link.isFile()) throw new SeedVaultError("storage-unavailable");
        const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
        try {
          const info = await handle.stat();
          if (!info.isFile()) throw new SeedVaultError("storage-unavailable");
          if (info.size > MAX_FILE_BYTES) throw new SeedVaultError("invalid-container");
          const text = await handle.readFile("utf8");
          if (text.length > MAX_FILE_BYTES) throw new SeedVaultError("invalid-container");
          return text;
        } finally {
          await handle.close();
        }
      } catch (error) {
        if (error instanceof SeedVaultError) throw error;
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
        // Windows: the file is briefly unavailable while a writer swaps it in.
        if (attempt < READ_RETRIES && isSharingViolation(error)) {
          await sleep(20 * (attempt + 1));
          continue;
        }
        throw new SeedVaultError("storage-unavailable");
      }
    }
  };

  interface Snapshot {
    records: Map<string, SeedVaultContainer>;
    text: string | null;
  }

  const load = async (yieldToWriter = false): Promise<Snapshot> => {
    const text = await readVaultText(yieldToWriter);
    return { records: text === null ? new Map() : parseFile(text), text };
  };

  /** The first bytes of a lock-like file as text; null when it cannot be read. */
  const readToken = async (file: string): Promise<string | null> => {
    try {
      const handle = await open(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
      try {
        const { buffer, bytesRead } = await handle.read(Buffer.alloc(MAX_LOCK_BYTES), 0, MAX_LOCK_BYTES, 0);
        return buffer.toString("utf8", 0, bytesRead);
      } finally {
        await handle.close();
      }
    } catch {
      return null;
    }
  };
  const readLockToken = () => readToken(lockPath);

  /**
   * Windows: antivirus, indexers, sync clients and readers briefly hold
   * files open; the rename then fails with EPERM/EACCES/EBUSY and is
   * retried. `stillValid` runs before every attempt, so a writer that lost
   * its lock while waiting stops instead of overwriting the new holder.
   */
  const renameWithRetry = async (from: string, to: string, stillValid: () => Promise<boolean>) => {
    const deadline = Date.now() + SWAP_TIMEOUT_MS;
    for (let attempt = 0; ; attempt += 1) {
      if (!(await stillValid())) throw new SeedVaultError("conflict");
      try {
        await rename(from, to);
        return;
      } catch (error) {
        if (Date.now() > deadline || !isSharingViolation(error)) throw error;
        await sleep(Math.min(20 * (attempt + 1), 200));
      }
    }
  };

  const fsyncDirectory = async () => {
    if (process.platform === "win32") return;
    const handle = await open(directory, "r");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  };

  /**
   * Removes temporary and moved-aside lock files that a crashed writer left
   * behind. Only this store's own names ("<file>.<12 hex>.tmp|stale"): any
   * other file next to the vault is the user's.
   */
  const sweepLeftovers = async () => {
    const prefix = `${basename(path)}.`;
    const names = await readdir(directory).catch(() => [] as string[]);
    await Promise.all(
      names
        .filter((name) => name.startsWith(prefix) && /^[0-9a-f]{12}\.(?:tmp|stale)$/u.test(name.slice(prefix.length)))
        .map(async (name) => {
          const full = join(directory, name);
          const info = await lstat(full).catch(() => null);
          if (info?.isFile() && Date.now() - info.mtimeMs > LEFTOVER_AGE_MS) await rm(full, { force: true }).catch(() => undefined);
        }),
    );
  };

  const save = async (snapshot: Snapshot, records: Map<string, SeedVaultContainer>, token: string) => {
    const text = serializeFile(records);
    // What is written must be readable back: an address or container the
    // reader would refuse, or a file over its size limit, is refused here,
    // before it can lock up the vault.
    parseFile(text);
    if (Buffer.byteLength(text, "utf8") > MAX_FILE_BYTES) throw new SeedVaultError("storage-unavailable");
    const temporary = `${path}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      const handle = await open(temporary, "wx", 0o600);
      try {
        await handle.writeFile(text, "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
      // Last check before the swap (and before every retry of it): still
      // our lock, still the file we read.
      await renameWithRetry(
        temporary,
        path,
        // The token is read again after the file: a lock taken over while the file was being read is seen.
        async () => (await readLockToken()) === token && (await readVaultText()) === snapshot.text && (await readLockToken()) === token,
      );
    } catch (error) {
      await rm(temporary, { force: true }).catch(() => undefined);
      throw new SeedVaultError(error instanceof SeedVaultError ? error.code : "storage-unavailable");
    }
    // The change is in place: a failure from here on must not report it as lost.
    await chmod(path, 0o600).catch(() => undefined);
    await fsyncDirectory().catch(() => undefined);
    void sweepLeftovers();
  };

  /** Creates the lock file exclusively with a fresh token; waits for a live holder, breaks a stale lock. */
  const acquireLock = async (createDirectory: boolean): Promise<string> => {
    const token = `${process.pid}:${randomBytes(16).toString("hex")}`;
    const deadline = Date.now() + LOCK_TIMEOUT_MS;
    if (createDirectory) await mkdir(directory, { recursive: true, mode: 0o700 }).catch(() => undefined);
    let deniedSince: number | null = null;
    // The holder seen at the last look at the lock, the number of looks, when to look next and until when to hurry.
    let holder: string | null = null;
    let looks = 0;
    let lookAt = 0;
    let hurryUntil = 0;
    for (;;) {
      // Checked on every round, whatever the round found: nothing below may loop without a limit.
      if (Date.now() > deadline) throw new SeedVaultError("storage-unavailable");
      try {
        const handle = await open(lockPath, "wx", 0o600);
        try {
          await handle.writeFile(token, "utf8");
        } catch {
          // Not ours without the token (disk full): do not leave an empty lock behind.
          await handle.close().catch(() => undefined);
          await rm(lockPath, { force: true }).catch(() => undefined);
          throw new SeedVaultError("storage-unavailable");
        }
        await handle.close();
        return token;
      } catch (error) {
        if (error instanceof SeedVaultError) throw error;
        const code = (error as NodeJS.ErrnoException).code;
        // No directory, and this operation creates none: there is no vault here.
        if (code === "ENOENT" && !createDirectory) throw new SeedVaultError("not-found");
        if (code === "EEXIST") deniedSince = null;
        // Windows reports a lock file that is just being removed as EPERM,
        // for a moment. One that stays refused is a directory we may not
        // write to, as a refused create is elsewhere.
        else if (process.platform === "win32" && isSharingViolation(error)) {
          deniedSince ??= Date.now();
          if (Date.now() - deniedSince > LOCK_DENIED_MS) throw new SeedVaultError("storage-unavailable");
        } else throw new SeedVaultError("storage-unavailable");
      }
      // Overtaken (see below): until the next look only the create is tried, with no pause.
      if (Date.now() < hurryUntil && Date.now() < lookAt) {
        await nextTurn();
        continue;
      }
      const staleToken = await readLockToken();
      const lockInfo = await lstat(lockPath).catch(() => null);
      // Something else than a lock file sits there (a directory, a link): not ours to move.
      if (lockInfo && !lockInfo.isFile()) throw new SeedVaultError("storage-unavailable");
      const age = lockInfo ? Date.now() - lockInfo.mtimeMs : 0;
      // Far in the future counts as stale too (a clock that was set back).
      if (Math.abs(age) > LOCK_STALE_MS) {
        // Move it aside rather than delete it: if it was a live holder after
        // all, its own pre-write check sees the token gone and it aborts.
        const aside = `${path}.${randomBytes(6).toString("hex")}.stale`;
        const moved = await rename(lockPath, aside).then(() => true, () => false);
        if (moved) {
          // Another waiter may have broken the stale lock first and taken a
          // fresh one, which is what we then moved: put that one back.
          const movedToken = await readToken(aside);
          if (movedToken !== staleToken) await link(aside, lockPath).catch(() => undefined);
          await rm(aside, { force: true }).catch(() => undefined);
          continue;
        }
      }
      // The same process released the lock and took it again while this
      // writer paused: it writes in a loop, and the moment between its
      // writes is too short to be met by a writer that pauses. For a short
      // time this writer tries without pausing, so it gets the next turn.
      if (staleToken !== null && holder !== null && staleToken !== holder && tokenOwner(staleToken) === tokenOwner(holder)) {
        hurryUntil = Date.now() + LOCK_HURRY_MS;
      }
      if (staleToken !== null) holder = staleToken;
      // Jitter, so waiters do not wake together.
      const pause = Math.min(25 * 2 ** Math.min(looks, 3), 200) * (0.5 + Math.random());
      looks += 1;
      if (Date.now() < hurryUntil) lookAt = Date.now() + pause;
      else await sleep(pause);
    }
  };

  /**
   * Removes our lock. Another program that has the lock file open (a
   * scanner, an indexer) makes the removal fail on Windows; left there, the
   * lock would hold up the next writer until it counts as stale. So the
   * removal is retried for a short time, each time only while the lock is
   * still ours.
   */
  const releaseLock = async (token: string) => {
    const deadline = Date.now() + LOCK_DENIED_MS;
    for (let attempt = 0; ; attempt += 1) {
      const current = await readLockToken();
      // Another holder's lock, or no lock file at all: nothing of ours to remove.
      if (current !== null && current !== token) return;
      if (current === null && !(await lstat(lockPath).then(() => true, (error: unknown) => (error as NodeJS.ErrnoException).code !== "ENOENT"))) return;
      try {
        // Unreadable just now (held open by another program): it is removed on a later round, once it reads as ours.
        if (current === token) {
          await rm(lockPath, { force: true });
          return;
        }
      } catch (error) {
        if (!isSharingViolation(error)) return;
      }
      if (Date.now() > deadline) return;
      await sleep(Math.min(20 * (attempt + 1), 200));
    }
  };

  /** Runs one operation at a time, in this process and across processes. */
  const exclusive = <T>(body: (token: string) => Promise<T>, createDirectory = true): Promise<T> => {
    const locked = async () => {
      const token = await acquireLock(createDirectory);
      // Keeps a live lock fresh, so it is never mistaken for a crashed one.
      const heartbeat = setInterval(() => {
        void readLockToken().then((current) => {
          if (current === token) {
            const now = new Date();
            return utimes(lockPath, now, now);
          }
          return undefined;
        }).catch(() => undefined);
      }, LOCK_HEARTBEAT_MS);
      heartbeat.unref();
      try {
        return await body(token);
      } finally {
        clearInterval(heartbeat);
        // Release only our own lock, never one a later holder created.
        await releaseLock(token);
      }
    };
    const run = queue.then(locked, locked);
    queue = run.catch(() => undefined);
    return run;
  };

  const toRecord = (address: string, container: SeedVaultContainer | undefined): SeedVaultRecord | null =>
    container ? { address, container } : null;

  const checked = (address: string): string => {
    if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
    return address;
  };
  const entry = (record: SeedVaultRecord): SeedVaultRecord => {
    if (typeof record !== "object" || record === null) throw new SeedVaultError("invalid-container");
    return { address: checked(record.address), container: parseSeedVaultContainer(record.container) };
  };

  return {
    get: async (address) => {
      const key = checked(address);
      return toRecord(key, (await load(true)).records.get(key));
    },
    listAddresses: async () => [...(await load(true)).records.keys()].sort(),
    add: async (record) => {
      const { address, container } = entry(record);
      return exclusive(async (token) => {
        const snapshot = await load();
        if (snapshot.records.has(address)) throw new SeedVaultError("exists");
        const records = new Map(snapshot.records);
        records.set(address, container);
        await save(snapshot, records, token);
      });
    },
    replace: async (address, expected, next) => {
      const key = checked(address);
      const validNext = parseSeedVaultContainer(next);
      const validExpected = parseSeedVaultContainer(expected);
      return exclusive(async (token) => {
        const snapshot = await load();
        const current = snapshot.records.get(key);
        if (!current) throw new SeedVaultError("not-found");
        if (!isSameSeedVaultContainer(current, validExpected)) throw new SeedVaultError("conflict");
        const records = new Map(snapshot.records);
        records.set(key, validNext);
        await save(snapshot, records, token);
      }, false);
    },
    overwrite: async (record) => {
      const { address, container } = entry(record);
      return exclusive(async (token) => {
        const snapshot = await load();
        const records = new Map(snapshot.records);
        records.set(address, container);
        await save(snapshot, records, token);
      });
    },
    remove: async (address) => {
      const key = checked(address);
      return exclusive(async (token) => {
        const snapshot = await load();
        if (!snapshot.records.has(key)) throw new SeedVaultError("not-found");
        const records = new Map(snapshot.records);
        records.delete(key);
        await save(snapshot, records, token);
      }, false);
    },
  };
};
