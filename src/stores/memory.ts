import { isClassicAddress } from "../constants.js";
import { isSameSeedVaultContainer, parseSeedVaultContainer } from "../container.js";
import { SeedVaultError } from "../errors.js";
import type { SeedVaultRecord, SeedVaultStore } from "../store.js";

const isObject = (value: unknown): value is SeedVaultRecord => typeof value === "object" && value !== null;

const checked = (address: string): string => {
  if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
  return address;
};

/** In-process store: for tests and short-lived tools. Nothing survives the process. */
export const createMemoryStore = (initial: ReadonlyArray<SeedVaultRecord> = []): SeedVaultStore => {
  const records = new Map<string, SeedVaultRecord>();
  const put = (record: SeedVaultRecord) => {
    if (!isObject(record)) throw new SeedVaultError("invalid-container");
    const address = checked(record.address);
    records.set(address, { address, container: parseSeedVaultContainer(record.container) });
  };
  if (!Array.isArray(initial)) throw new SeedVaultError("invalid-container");
  for (const record of initial) {
    // Two versions of one address: which one is meant is not ours to guess.
    if (isObject(record) && records.has(record.address)) throw new SeedVaultError("exists");
    put(record);
  }

  return {
    // Copies: a caller mutating a returned record must not change the store.
    get: async (address) => {
      const record = records.get(checked(address));
      return record ? { address: record.address, container: { ...record.container } } : null;
    },
    listAddresses: async () => [...records.keys()].sort(),
    add: async (record) => {
      if (isObject(record) && records.has(record.address)) throw new SeedVaultError("exists");
      put(record);
    },
    replace: async (address, expected, next) => {
      const validNext = parseSeedVaultContainer(next);
      const validExpected = parseSeedVaultContainer(expected);
      const current = records.get(checked(address));
      if (!current) throw new SeedVaultError("not-found");
      if (!isSameSeedVaultContainer(current.container, validExpected)) throw new SeedVaultError("conflict");
      records.set(address, { address, container: validNext });
    },
    overwrite: async (record) => {
      put(record);
    },
    remove: async (address) => {
      if (!records.delete(checked(address))) throw new SeedVaultError("not-found");
    },
  };
};
