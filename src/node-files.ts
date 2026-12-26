import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { link, open, unlink, type FileHandle } from "node:fs/promises";
import { basename, dirname } from "node:path";

/**
 * Flags for opening what should be a regular file. Without O_NONBLOCK,
 * opening a FIFO waits until another process opens its other end, which
 * may be never. With the flag the open returns, and the type check on the
 * handle then refuses the FIFO. Windows has no such flag, and a regular
 * file is read the same with or without it.
 */
export const READ_FLAGS = fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0);

/** Size of the reads that follow the first one. */
const CHUNK_BYTES = 65_536;

/**
 * The content of an open regular file, or null when it holds more than
 * `limit` bytes. The size a file reports only sizes the first read: a file
 * can grow after it was checked, and some (procfs) report 0 whatever they
 * hold. So the reading itself stops, one byte past the limit.
 */
export const readAtMost = async (handle: FileHandle, limit: number, sizeHint: number): Promise<Buffer | null> => {
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const room = limit + 1 - total;
    if (room <= 0) return null;
    const wanted = total === 0 ? Math.max(sizeHint, 0) + 1 : CHUNK_BYTES;
    const chunk = Buffer.allocUnsafe(Math.min(room, wanted));
    const { bytesRead } = await handle.read(chunk, 0, chunk.length, total);
    if (bytesRead === 0) return Buffer.concat(chunks, total);
    chunks.push(chunk.subarray(0, bytesRead));
    total += bytesRead;
  }
};

/** Makes a rename, a link or a removal in the directory durable (POSIX; Windows has no such call). */
export const syncDirectory = async (directory: string): Promise<void> => {
  if (process.platform === "win32") return;
  const handle = await open(directory, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
};

/** Removes a file this module made. A directory is never removed, and a failure is not reported. */
const removeOwn = (path: string) => unlink(path).catch(() => undefined);

/** Creates `path` (it must not exist), writes the text and flushes it; a file that could not be completed is removed. */
const createAndFlush = async (path: string, text: string): Promise<void> => {
  const handle = await open(path, "wx", 0o600);
  try {
    try {
      await handle.writeFile(text, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch (error) {
    // Created above, so ours to remove.
    await removeOwn(path);
    throw error;
  }
};

/** What the temporary name adds to a file name: ".<12 hex>.tmp". */
const TEMPORARY_SUFFIX_LENGTH = 17;
/** The longest file name of the common file systems, in bytes (ext4, APFS) or UTF-16 units (NTFS). */
const MAX_NAME_LENGTH = 255;

/**
 * Writes `text` to a new file at `path`. Nothing that exists there is
 * replaced (the error then has the code EEXIST), and the file gets its
 * name only when it is complete and flushed to disk: the text goes to a
 * temporary file next to it, and a hard link then gives that file the
 * name. A hard link never replaces a file and never follows a symlink. On
 * a file system without hard links (FAT, exFAT), and for a name so long
 * that the temporary name next to it cannot exist, the file is created
 * under its own name and removed again if it cannot be completed.
 */
export const writeNewFile = async (path: string, text: string): Promise<void> => {
  const underOwnName = async () => {
    await createAndFlush(path, text);
    await syncDirectory(dirname(path)).catch(() => undefined);
  };
  // The length decides: Windows reports a name that is too long as a
  // missing file. The error code covers file systems with a lower limit.
  if (Buffer.byteLength(basename(path), "utf8") + TEMPORARY_SUFFIX_LENGTH > MAX_NAME_LENGTH) return underOwnName();
  const temporary = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await createAndFlush(temporary, text);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENAMETOOLONG") throw error;
    return underOwnName();
  }
  try {
    try {
      await link(temporary, path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") throw error;
      await createAndFlush(path, text);
    }
  } finally {
    await removeOwn(temporary);
  }
  await syncDirectory(dirname(path)).catch(() => undefined);
};
