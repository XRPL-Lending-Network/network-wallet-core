import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, lstat, mkdir, open, readdir, rename, rmdir, unlink, utimes } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";

import { SEED_VAULT_FILE_FORMAT, SEED_VAULT_FILE_VERSION, isClassicAddress } from "../constants.js";
import { isSameSeedVaultContainer, parseSeedVaultContainer, type SeedVaultContainer } from "../container.js";
import { SeedVaultError } from "../errors.js";
import { parseJsonStrict } from "../json.js";
import { READ_FLAGS, readAtMost, syncDirectory } from "../node-files.js";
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
/** The name of a writer's temporary file inside the folder it makes for it. */
const HOLDER_FILE = "next";
/**
 * The longest file name a vault can have and still be written: the store
 * adds up to 19 characters to it (".<12 hex>.stale"), and a file name has
 * at most 255. Windows reports a longer name as a missing file, which the
 * store would take for a folder that is already gone.
 */
const MAX_VAULT_NAME_BYTES = 255 - 19;
/** Removes a file. A missing one is fine; a directory is never removed. */
const removeFile = async (file: string) => {
  try {
    await unlink(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
};
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
/** A record is about 1 KiB at most in normal use; a larger file is not a vault file. */
const MAX_FILE_BYTES = 4 * 1024 * 1024;
/** A lock token is "<pid>:<32 hex>"; nothing longer is read from a lock file. */
const MAX_LOCK_BYTES = 128;
const READ_RETRIES = 5;
/** Windows: how long a reader stays out of a writer's way (see readVaultText). */
const READER_YIELD_MS = 15;
const READER_YIELD_ROUNDS = 8;
/**
 * Whether a file system that ignores letter case and Unicode composition
 * takes two names for one. Both cases are compared: lower case writes a
 * capital sigma at the end of a word with another letter than elsewhere.
 */
const sameName = (left: string, right: string) => {
  const first = left.normalize("NFC");
  const second = right.normalize("NFC");
  return first.toLowerCase() === second.toLowerCase() || first.toUpperCase() === second.toUpperCase();
};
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
 * - Every change is written to a temporary file (mode 0600) in a folder of
 *   the writer's own (`<path>.<12 hex>.tmp/`), fsynced and renamed over the
 *   old file (then the directory is fsynced on POSIX), so a crash leaves
 *   the old file or the new one.
 * - Every write holds a lock file (`<path>.lock`, created exclusively,
 *   holding a random token). The holder refreshes its mtime while it works;
 *   only a lock left untouched for LOCK_STALE_MS (a crashed holder) is
 *   broken. A lock is never put back once it was moved.
 * - A writer that got the lock moves the folder of every other writer
 *   aside and only then reads the vault (see evictLeftovers).
 * - Before replacing the file, a writer checks that the lock still holds
 *   its token and that the file is byte-for-byte what it loaded. If another
 *   writer got in (a broken lock, a paused process), the change fails with
 *   "conflict" instead of overwriting the other writer's records. A writer
 *   that stalls after this check and loses its lock finds its folder moved,
 *   has nothing left to rename, and fails the same way.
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
        const handle = await open(path, READ_FLAGS | (fsConstants.O_NOFOLLOW ?? 0));
        try {
          const info = await handle.stat();
          if (!info.isFile()) throw new SeedVaultError("storage-unavailable");
          if (info.size > MAX_FILE_BYTES) throw new SeedVaultError("invalid-container");
          // The read enforces the limit too: the file may have grown since the check.
          const bytes = await readAtMost(handle, MAX_FILE_BYTES, info.size);
          if (bytes === null) throw new SeedVaultError("invalid-container");
          return bytes.toString("utf8");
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

  /** The token in the lock file; null when there is no lock file or it cannot be read. */
  const readLockToken = async (): Promise<string | null> => {
    try {
      const handle = await open(lockPath, READ_FLAGS | (fsConstants.O_NOFOLLOW ?? 0));
      try {
        // A FIFO or a device is no lock file, and reading one could wait for ever.
        if (!(await handle.stat()).isFile()) return null;
        const { buffer, bytesRead } = await handle.read(Buffer.alloc(MAX_LOCK_BYTES), 0, MAX_LOCK_BYTES, 0);
        return buffer.toString("utf8", 0, bytesRead);
      } finally {
        await handle.close();
      }
    } catch {
      return null;
    }
  };

  /**
   * Windows: antivirus, indexers, sync clients and readers briefly hold
   * files open; the rename then fails with EPERM/EACCES/EBUSY and is
   * retried. `stillValid` runs before every attempt, so a writer that lost
   * its lock while waiting stops instead of overwriting the new holder. The
   * check and the rename are two steps; what covers a writer that stalls
   * between them is evictLeftovers.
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

  const fsyncDirectory = () => syncDirectory(directory);

  /**
   * Run by a writer right after it took the lock, before it reads the
   * vault: moves the folder of every other writer aside.
   *
   * A writer checks its lock and then renames its temporary file over the
   * vault, in two steps. One that stalls between them until its lock is
   * broken would replace the file of the writer that took over. Its
   * temporary file therefore sits in a folder of its own, and the writer
   * that takes over renames that folder: the path the late writer is about
   * to rename no longer exists, so it fails, with `conflict`. If its rename
   * came first, the vault read below already holds its change.
   *
   * The folder is renamed first; the file is not removed under its old
   * name. On Windows a removal opens the file and then deletes what it has
   * open, so a file that is renamed over the vault in between takes the
   * vault with it. A folder cannot be confused with the vault this way,
   * and Windows refuses to rename a folder while a file in it is open,
   * which covers a writer that is inside its own rename at that moment.
   *
   * Elsewhere a rename that was already under way when the folder moved
   * goes on inside the moved folder. There the file is then removed from
   * it, which settles the matter: the file is gone because that rename
   * landed, and the vault read below holds its change, or the rename
   * finds no file.
   *
   * A write is refused when the directory cannot be listed, such a folder
   * cannot be moved or (off Windows) the file in it cannot be removed,
   * because nothing would then hold its writer back. Only names of the form "<file>.<12 hex>.tmp" and ".stale" are
   * touched. The name of the vault is compared without regard to letter
   * case and Unicode composition: where the file system ignores them
   * (Windows, macOS), another process may have opened this vault under
   * another spelling, and its folders carry that spelling.
   */
  const evictLeftovers = async () => {
    const own = basename(path);
    let names: string[];
    try {
      names = await readdir(directory);
    } catch {
      throw new SeedVaultError("storage-unavailable");
    }
    for (const name of names) {
      const [, vaultName, kind] = /^(.+)\.[0-9a-f]{12}\.(tmp|stale)$/su.exec(name) ?? [];
      if (vaultName === undefined || !sameName(vaultName, own)) continue;
      const full = join(directory, name);
      let info;
      try {
        info = await lstat(full);
      } catch (error) {
        // Gone since the listing: its writer finished.
        if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw new SeedVaultError("storage-unavailable");
      }
      // The store makes regular files and folders only; a link or anything else under such a name is not its own.
      if (!info.isFile() && !info.isDirectory()) continue;
      if (kind === "tmp" && info.isDirectory()) await moveAside(full);
      // The temporary file of a version before 1.0.2. Its writer, if it is
      // still alive, renames it over the vault, and on Windows a removal by
      // name would follow it there. Windows keeps it.
      else if (kind === "tmp" && process.platform === "win32") continue;
      // The rest is left over: a folder or a lock that was moved aside, such
      // a temporary file elsewhere. Removed once it is old.
      else if (Date.now() - info.mtimeMs > LEFTOVER_AGE_MS) await discard(full, info.isDirectory()).catch(() => undefined);
    }
  };

  /** Removes a moved-aside folder with the one file a writer keeps in it, or a single file. Anything else in a folder keeps it. */
  const discard = async (leftover: string, isFolder: boolean) => {
    if (!isFolder) return removeFile(leftover);
    await removeFile(join(leftover, HOLDER_FILE));
    await rmdir(leftover);
  };

  /** Renames the folder of another writer, so that the path of its temporary file is gone, then removes the file and the folder. */
  const moveAside = async (holder: string) => {
    const aside = `${path}.${randomBytes(6).toString("hex")}.stale`;
    const deadline = Date.now() + LOCK_DENIED_MS;
    for (let attempt = 0; ; attempt += 1) {
      try {
        await rename(holder, aside);
        break;
      } catch (error) {
        // Its writer removed it: that writer is done.
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
        // Windows: refused while a file in the folder is open (its writer is at work, a scanner reads it).
        if (process.platform !== "win32" || Date.now() > deadline || !isSharingViolation(error)) throw new SeedVaultError("storage-unavailable");
        await sleep(Math.min(20 * (attempt + 1), 200));
      }
    }
    try {
      await removeFile(join(aside, HOLDER_FILE));
    } catch {
      // Off Windows only this removal stops a rename that was under way (see
      // evictLeftovers). On Windows the folder rename did, and a scanner
      // may hold the moved file for a moment.
      if (process.platform !== "win32") throw new SeedVaultError("storage-unavailable");
    }
    await rmdir(aside).catch(() => undefined);
  };

  const save = async (snapshot: Snapshot, records: Map<string, SeedVaultContainer>, token: string) => {
    const text = serializeFile(records);
    // What is written must be readable back: an address or container the
    // reader would refuse, or a file over its size limit, is refused here,
    // before it can lock up the vault.
    parseFile(text);
    if (Buffer.byteLength(text, "utf8") > MAX_FILE_BYTES) throw new SeedVaultError("storage-unavailable");
    // A folder of this writer's own: see evictLeftovers.
    const holder = `${path}.${randomBytes(6).toString("hex")}.tmp`;
    const temporary = join(holder, HOLDER_FILE);
    let made = false;
    try {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      await mkdir(holder, { mode: 0o700 });
      made = true;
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
      await discard(holder, true).catch(() => undefined);
      if (error instanceof SeedVaultError) throw new SeedVaultError(error.code);
      // The folder was made above and is gone: a writer that took the lock over has moved it.
      throw new SeedVaultError(made && (error as NodeJS.ErrnoException).code === "ENOENT" ? "conflict" : "storage-unavailable");
    }
    // The change is in place: a failure from here on must not report it as lost.
    await chmod(path, 0o600).catch(() => undefined);
    await rmdir(holder).catch(() => undefined);
    await fsyncDirectory().catch(() => undefined);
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
          await removeFile(lockPath).catch(() => undefined);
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
        // Moved aside and then removed: a rename frees the name at once,
        // also where a removed file keeps its name for as long as another
        // program has it open (Windows). Another waiter may have broken
        // the stale lock first and taken a fresh one, and then that one is
        // moved. It is not put back. A token appears at the lock path only
        // when its holder creates the lock, and that holder then moves the
        // other writers' folders aside and reads the vault; a lock that
        // came back later would have a holder that did neither. The holder
        // that lost its lock this way fails with "conflict".
        const aside = `${path}.${randomBytes(6).toString("hex")}.stale`;
        const moved = await rename(lockPath, aside).then(() => true, () => false);
        if (moved) {
          await removeFile(aside).catch(() => undefined);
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
          await removeFile(lockPath);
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
      if (Buffer.byteLength(basename(path), "utf8") > MAX_VAULT_NAME_BYTES) throw new SeedVaultError("storage-unavailable");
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
        await evictLeftovers();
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
