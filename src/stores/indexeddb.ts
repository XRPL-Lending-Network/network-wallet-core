import { SEED_VAULT_DB_NAME, SEED_VAULT_DB_VERSION, SEED_VAULT_STORE_NAME, isClassicAddress } from "../constants.js";
import { isSameSeedVaultContainer, parseSeedVaultContainer, type SeedVaultContainer } from "../container.js";
import { SeedVaultError } from "../errors.js";
import type { SeedVaultRecord, SeedVaultStore } from "../store.js";

const requestResult = <T>(request: IDBRequest<T>): Promise<T> =>
  new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

const transactionDone = (transaction: IDBTransaction): Promise<void> =>
  new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error ?? new Error("aborted"));
    transaction.onerror = () => reject(transaction.error ?? new Error("failed"));
  });

/** A stored row as a record; the row must be keyed by the address it was asked for. */
const toRecord = (value: unknown, key: string): SeedVaultRecord | null => {
  if (value === undefined) return null;
  if (typeof value !== "object" || value === null) throw new SeedVaultError("invalid-container");
  const { address, container } = value as { address?: unknown; container?: unknown };
  if (address !== key) throw new SeedVaultError("invalid-container");
  return { address: key, container: parseSeedVaultContainer(container) };
};

const checked = (address: string): string => {
  if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
  return address;
};

/** Store errors leave as a SeedVaultError; an IndexedDB error never reaches the caller. */
const guard = async <T>(run: () => Promise<T>): Promise<T> => {
  try {
    return await run();
  } catch (error) {
    if (error instanceof SeedVaultError) throw error;
    throw new SeedVaultError("storage-unavailable");
  }
};

/** Browser store: one IndexedDB object store keyed by address (same database name and layout as the Lending Network web app). */
/**
 * The part of `IDBFactory` the store is given. Declared here so that the
 * package's types do not need TypeScript's DOM library in a Node project.
 */
export interface IndexedDbFactory {
  open(name: string, version?: number): unknown;
}

export const createIndexedDbStore = (
  getFactory: () => IndexedDbFactory | undefined = () => globalThis.indexedDB,
): SeedVaultStore => {
  let database: Promise<IDBDatabase> | null = null;

  const open = () => {
    database ??= new Promise<IDBDatabase>((resolve, reject) => {
      const factory = getFactory() as IDBFactory | undefined;
      if (!factory) {
        reject(new SeedVaultError("storage-unavailable"));
        return;
      }
      const request = factory.open(SEED_VAULT_DB_NAME, SEED_VAULT_DB_VERSION);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(SEED_VAULT_STORE_NAME)) {
          request.result.createObjectStore(SEED_VAULT_STORE_NAME, { keyPath: "address" });
        }
      };
      let gaveUp = false;
      request.onsuccess = () => {
        const db = request.result;
        // Opened after we already reported "blocked": nobody holds it.
        if (gaveUp) {
          db.close();
          return;
        }
        // Another tab upgrading the schema: let it, reopen on next use.
        db.onversionchange = () => {
          db.close();
          database = null;
        };
        // Closed by the browser (storage cleared, device error): reopen on next use.
        db.onclose = () => {
          database = null;
        };
        resolve(db);
      };
      request.onerror = () =>
        // The database exists at a higher version: retrying cannot help, the application must be updated.
        reject(request.error?.name === "VersionError" ? new SeedVaultError("unsupported-version") : request.error);
      request.onblocked = () => {
        gaveUp = true;
        reject(new SeedVaultError("storage-unavailable"));
      };
    }).catch((error: unknown) => {
      database = null;
      throw error;
    });
    return database;
  };

  const run = async <T>(
    mode: IDBTransactionMode,
    body: (store: IDBObjectStore, transaction: IDBTransaction) => Promise<T>,
  ): Promise<T> => {
    // A new key must be on disk before the caller is told it is stored.
    const begin = async () =>
      (await open()).transaction(SEED_VAULT_STORE_NAME, mode, mode === "readwrite" ? { durability: "strict" } : undefined);
    let transaction: IDBTransaction;
    try {
      transaction = await begin();
    } catch (error) {
      if (error instanceof SeedVaultError) throw error;
      // A cached connection the browser closed without telling us: open a new one, once.
      database = null;
      transaction = await begin();
    }
    const done = transactionDone(transaction);
    let result: T;
    try {
      result = await body(transaction.objectStore(SEED_VAULT_STORE_NAME), transaction);
    } catch (error) {
      try {
        transaction.abort();
      } catch {
        // Already finished, so there is nothing to roll back.
      }
      await done.catch(() => undefined);
      throw error;
    }
    await done;
    return result;
  };

  /** The row as stored, with any fields another version of the app keeps next to the container. */
  const rawRow = async (store: IDBObjectStore, address: string): Promise<Record<string, unknown>> => {
    const row: unknown = await requestResult(store.get(address));
    return typeof row === "object" && row !== null ? (row as Record<string, unknown>) : {};
  };

  const entry = (record: SeedVaultRecord): SeedVaultRecord => {
    if (typeof record !== "object" || record === null) throw new SeedVaultError("invalid-container");
    return { address: checked(record.address), container: parseSeedVaultContainer(record.container) };
  };

  return {
    // The address is checked first: IndexedDB would also take a key range or an array as a key.
    get: (address) =>
      guard(async () => {
        const key = checked(address);
        return run("readonly", async (store) => toRecord(await requestResult(store.get(key)), key));
      }),
    listAddresses: () =>
      guard(() =>
        run("readonly", async (store) =>
          (await requestResult(store.getAllKeys())).filter((key): key is string => isClassicAddress(key)).sort(),
        ),
      ),
    add: (record) =>
      guard(async () => {
        const stored = entry(record);
        return run("readwrite", async (store) => {
          try {
            await requestResult(store.add(stored));
          } catch (error) {
            // By name: an error from another realm is not an instance of this realm's DOMException.
            if ((error as { name?: unknown } | null)?.name === "ConstraintError") throw new SeedVaultError("exists");
            throw error;
          }
        });
      }),
    replace: (address, expected, next) =>
      guard(async () => {
        const key = checked(address);
        const validNext = parseSeedVaultContainer(next);
        const validExpected = parseSeedVaultContainer(expected);
        return run("readwrite", async (store) => {
          const row = await rawRow(store, key);
          const current = toRecord(Object.keys(row).length === 0 ? undefined : row, key);
          if (!current) throw new SeedVaultError("not-found");
          if (!isSameSeedVaultContainer(current.container, validExpected)) throw new SeedVaultError("conflict");
          await requestResult(store.put({ ...row, address: key, container: validNext }));
        });
      }),
    overwrite: (record) =>
      guard(async () => {
        const stored = entry(record);
        return run("readwrite", async (store) => {
          await requestResult(store.put({ ...(await rawRow(store, stored.address)), ...stored }));
        });
      }),
    remove: (address) =>
      guard(async () => {
        const key = checked(address);
        return run("readwrite", async (store) => {
          // Checked and deleted in one transaction, so two callers cannot both be told they deleted it.
          if ((await requestResult(store.getKey(key))) === undefined) throw new SeedVaultError("not-found");
          await requestResult(store.delete(key));
        });
      }),
  };
};
