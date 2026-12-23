import {
  SEED_VAULT_BACKUP_FORMAT,
  SEED_VAULT_BACKUP_MAX_BYTES,
  SEED_VAULT_BACKUP_VERSION,
  isClassicAddress,
} from "./constants.js";
import { parseSeedVaultContainer, type SeedVaultContainer } from "./container.js";
import { SeedVaultError } from "./errors.js";
import { parseJsonStrict } from "./json.js";

/** The exported file: the stored container as is, plus its address. It does not contain the secret. */
export interface SeedVaultBackup {
  format: typeof SEED_VAULT_BACKUP_FORMAT;
  version: typeof SEED_VAULT_BACKUP_VERSION;
  address: string;
  container: SeedVaultContainer;
}

export const serializeSeedVaultBackup = (address: string, container: SeedVaultContainer): string => {
  if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
  return JSON.stringify(
    {
      format: SEED_VAULT_BACKUP_FORMAT,
      version: SEED_VAULT_BACKUP_VERSION,
      address,
      container: parseSeedVaultContainer(container),
    } satisfies SeedVaultBackup,
    null,
    2,
  );
};

/** A BOM added by a text editor is not part of the data. */
const withoutBom = (text: string) => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);

/**
 * Whether the text is JSON that names the backup format. A quick check for
 * choosing a restore flow; `parseSeedVaultBackup` validates the rest.
 */
export const isSeedVaultBackupText = (text: string): boolean => {
  if (typeof text !== "string" || text.length > SEED_VAULT_BACKUP_MAX_BYTES) return false;
  try {
    const parsed: unknown = JSON.parse(withoutBom(text));
    return typeof parsed === "object" && parsed !== null && (parsed as { format?: unknown }).format === SEED_VAULT_BACKUP_FORMAT;
  } catch {
    return false;
  }
};

/** Format check only; whether it decrypts is checked by `importBackup`. */
export const parseSeedVaultBackup = (text: string): SeedVaultBackup => {
  // Bytes, not UTF-16 units: the limit is the size of the file.
  if (typeof text !== "string") throw new SeedVaultError("invalid-container");
  if (text.length > SEED_VAULT_BACKUP_MAX_BYTES || new TextEncoder().encode(text).length > SEED_VAULT_BACKUP_MAX_BYTES) {
    throw new SeedVaultError("invalid-container");
  }
  let parsed: unknown;
  try {
    // A repeated key is refused: two "container" entries would leave it open which one is restored.
    parsed = parseJsonStrict(text);
  } catch {
    throw new SeedVaultError("invalid-container");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SeedVaultError("invalid-container");
  }
  const { address, container, format, version } = parsed as Record<string, unknown>;
  if (
    format !== SEED_VAULT_BACKUP_FORMAT ||
    version !== SEED_VAULT_BACKUP_VERSION ||
    !isClassicAddress(address)
  ) {
    throw new SeedVaultError("invalid-container");
  }
  return { address, container: parseSeedVaultContainer(container), format, version };
};

/** A file name for the backup; refuses anything but a classic address, so it can never contain a path. */
export const seedVaultBackupFileName = (address: string): string => {
  if (!isClassicAddress(address)) throw new SeedVaultError("invalid-container");
  return `xrpl-wallet-backup-${address}.json`;
};
