import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { link, open, unlink, type FileHandle } from "node:fs/promises";
import { dirname, join } from "node:path";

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

/**
 * Publishes a complete, flushed file without replacing an existing entry.
 * The temporary name is independent of the destination's name length.
 * A filesystem that cannot create the hard link cannot publish the file.
 */
export const writeNewFile = async (path: string, text: string): Promise<void> => {
  const directory = dirname(path);
  const temporary = join(directory, `.wallet-backup-${randomBytes(12).toString("hex")}.tmp`);
  await createAndFlush(temporary, text);
  try {
    await link(temporary, path);
  } finally {
    await removeOwn(temporary);
  }
  await syncDirectory(directory).catch(() => undefined);
};
