import type { SeedVaultContainer } from "./container.js";

/** One stored row: the public address (key) and its encrypted container. */
export interface SeedVaultRecord {
  address: string;
  container: SeedVaultContainer;
}

export interface SeedVaultStore {
  get(address: string): Promise<SeedVaultRecord | null>;
  listAddresses(): Promise<string[]>;
  /** Refuses ("exists") when the address already has a record. */
  add(record: SeedVaultRecord): Promise<void>;
  /**
   * Atomic compare-and-swap in one readwrite transaction: writes `next`
   * only if the stored container is still `expected` ("conflict" otherwise,
   * "not-found" without a record). Either the whole write lands or nothing.
   */
  replace(address: string, expected: SeedVaultContainer, next: SeedVaultContainer): Promise<void>;
  /** Explicit overwrite chosen by the user (re-import of an existing address). */
  overwrite(record: SeedVaultRecord): Promise<void>;
  /**
   * Deletes the record, checking that it exists in the same atomic step:
   * "not-found" when there is none. Of two overlapping calls for one
   * record, one succeeds and the other gets "not-found".
   */
  remove(address: string): Promise<void>;
}
