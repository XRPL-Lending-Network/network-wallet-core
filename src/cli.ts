#!/usr/bin/env node
import { openSync } from "node:fs";
import { open } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import tty from "node:tty";
import { parseArgs } from "node:util";

import xrpl from "xrpl";

import { SEED_VAULT_PASSWORD_MINIMUM_LENGTH, XRPL_CLASSIC_ADDRESS } from "./constants.js";
import { isSeedVaultError } from "./errors.js";
import { parseJsonStrict } from "./json.js";
import { READ_FLAGS, readAtMost, writeNewFile } from "./node-files.js";
import {
  createLocalWalletSecret,
  forgetLocalWalletSecret,
  generateLocalWalletSecret,
  type LocalWalletImportInput,
  type LocalWalletSecret,
} from "./secret.js";
import { seedVaultBackupFileName } from "./backup.js";
import { inspectTransaction, signMessage, signTransaction, verifyMessage, type PreparedTransaction } from "./signing.js";
import { createFileStore } from "./stores/file.js";
import { createSeedVault } from "./vault.js";

const USAGE = `Usage: network-wallet-core <command> [options]

Commands:
  generate [--algorithm ed25519|secp256k1]   Create a new account and store it encrypted
  import --type seed|mnemonic|xaman|hex      Store an existing secret (typed hidden on one line,
         [--algorithm ed25519|secp256k1]     or piped); --algorithm overrides a seed's own type
  list                                       List stored addresses
  sign-tx <address> [file] [--max-fee drops] Sign a prepared transaction JSON (file or stdin);
                                             shows it and asks to confirm unless --yes
         [--require-silent-warnings]         Refuse if xrpl.js warnings cannot be suppressed
  sign-message <address> <message>           Sign a text message
  verify-message <json-file> [--address r..] Verify a sign-message result
  change-password <address>                  Re-encrypt under a new password
  export-backup <address> [--out file]       Write the encrypted backup file
  import-backup <file>                       Store an account from a backup file
  reveal <address> --yes                     Print the secret (seed, words or hex key)
  remove <address> --yes                     Delete the stored record (asks no password)

Options:
  --vault <path>   Vault file (default: $NETWORK_WALLET_CORE or ~/.network-wallet-core.json)
  --overwrite      Replace an existing vault record for the same address
  --yes            Confirm reveal, remove and sign-tx without asking

Passwords and secrets are read from the terminal without echo (also when
stdin is redirected). For scripts, set NETWORK_WALLET_CORE_PASSWORD (plus
NETWORK_WALLET_CORE_NEW_PASSWORD for change-password) and pipe the secret
into import (a BIP-39 passphrase, if the mnemonic has one, goes in
NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE). Secrets are never accepted as command-line
arguments. Signing is offline: prepare the transaction (Fee, Sequence,
LastLedgerSequence) beforehand and submit the printed tx_blob yourself.
The Fee limit is 1 XRP unless --max-fee says otherwise.
Set NETWORK_WALLET_CORE_NO_PROMPT=1 to fail instead of asking on the terminal.`;

/**
 * Everything outside printable ASCII as a \u escape: text that came from a
 * file or an argument cannot move the cursor, recolour or reorder what the
 * terminal shows (escape sequences, C1 controls, bidi and zero-width marks).
 */
const printable = (text: string): string =>
  text.replace(/[^\x20-\x7E\n]/gu, (char) =>
    Array.from({ length: char.length }, (_, index) => `\\u${char.charCodeAt(index).toString(16).padStart(4, "0")}`).join(""),
  );

/** An error whose text is ours and fixed: safe to print. */
class CliError extends Error {}

const fail = (message: string): never => {
  process.stderr.write(`${printable(message)}\n`);
  process.exit(1);
};

/** Transactions, backups and message files are a few KiB; more is a mistake. */
const MAX_INPUT_BYTES = 1024 * 1024;

const readStdin = async (): Promise<string> => {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += (chunk as Buffer).length;
    if (size > MAX_INPUT_BYTES) throw new CliError("The input is too large.");
    chunks.push(chunk as Buffer);
  }
  const all = Buffer.concat(chunks);
  try {
    return all.toString("utf8");
  } finally {
    // The piped text may be a secret: wipe the buffers we own.
    all.fill(0);
    for (const chunk of chunks) chunk.fill(0);
  }
};

/** Reads a small text file; errors never quote the path or the content. */
const readTextFile = async (path: string, what: string): Promise<string> => {
  let handle;
  try {
    // A FIFO in place of the file must not make the open wait: the type is checked on the handle.
    handle = await open(path, READ_FLAGS);
  } catch {
    throw new CliError(`${what}: the file cannot be opened.`);
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > MAX_INPUT_BYTES) throw new CliError(`${what}: the file is not a regular file of a sane size.`);
    // The read enforces the limit too: the file may grow, or report a size it does not have.
    const bytes = await readAtMost(handle, MAX_INPUT_BYTES, info.size);
    if (bytes === null) throw new CliError(`${what}: the file is not a regular file of a sane size.`);
    return bytes.toString("utf8");
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError(`${what}: the file cannot be read.`);
  } finally {
    await handle.close();
  }
};

/** What to do instead when there is no terminal to type into; `remedy` names the variable or the option for this input. */
const noTerminal = (remedy: string) => `No terminal to read from; ${remedy}.`;

/** The controlling terminal: stdin when it is one, otherwise /dev/tty (CONIN$ on Windows). */
const openTerminal = (): { input: tty.ReadStream; owned: boolean } | null => {
  if (process.env.NETWORK_WALLET_CORE_NO_PROMPT === "1") return null;
  if (process.stdin.isTTY) return { input: process.stdin as tty.ReadStream, owned: false };
  try {
    // Windows: the console input opened read-only cannot be put into raw mode, so no prompt could be read from it.
    const fd = process.platform === "win32" ? openSync("\\\\.\\CONIN$", "r+") : openSync("/dev/tty", "r");
    if (!tty.isatty(fd)) return null;
    return { input: new tty.ReadStream(fd), owned: true };
  } catch {
    return null;
  }
};

/** Whether a prompt could be read: a terminal that opens and accepts raw mode. */
const openTerminalAvailable = (): boolean => {
  const terminal = openTerminal();
  if (!terminal) return false;
  try {
    terminal.input.setRawMode(true);
    terminal.input.setRawMode(false);
    return true;
  } catch {
    return false;
  } finally {
    if (terminal.owned) terminal.input.destroy();
  }
};

/** Reads one line from the terminal, without echo unless `echo`. */
const promptHidden = (question: string, remedy: string, echo = false): Promise<string> =>
  new Promise((resolve, reject) => {
    const terminal = openTerminal();
    if (!terminal) {
      reject(new CliError(noTerminal(remedy)));
      return;
    }
    const { input, owned } = terminal;
    try {
      // Fails where the handle is a console we may not control (no real terminal).
      input.setRawMode(true);
    } catch {
      if (owned) input.destroy();
      reject(new CliError(noTerminal(remedy)));
      return;
    }
    process.stderr.write(question);
    input.resume();
    input.setEncoding("utf8");
    let value = "";
    const finish = () => {
      try {
        input.setRawMode(false);
      } catch {
        // The terminal is gone; nothing to restore.
      }
      input.pause();
      input.off("data", onData);
      input.off("end", onClosed);
      input.off("close", onClosed);
      input.off("error", onClosed);
      if (owned) input.destroy();
      process.stderr.write("\n");
    };
    // A hang-up must not look like an answer, nor leave the promise pending.
    const onClosed = () => {
      finish();
      reject(new CliError("The terminal closed before the input was complete."));
    };
    // Arrow keys and other escape sequences are not part of a password:
    // "none" | "esc" (just saw ESC) | "csi" (inside ESC [ ... until a final byte) | "ss3" (ESC O + one byte).
    // They are swallowed while typing, and the line is then refused: a
    // password silently missing a key the user pressed would lock them out.
    let escape: "none" | "esc" | "csi" | "ss3" = "none";
    let sawControl = false;
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (escape !== "none") {
          if (escape === "esc") escape = char === "[" ? "csi" : char === "O" ? "ss3" : "none";
          else if (escape === "ss3" || (char >= "@" && char <= "~")) escape = "none";
          continue;
        }
        if (char === "\u001b") {
          escape = "esc";
          sawControl = true;
          continue;
        }
        if (char === "\r" || char === "\n" || char === "\u0004") {
          finish();
          if (sawControl) reject(new CliError("The input contained control keys (arrows, Tab, Escape, Ctrl); nothing was done. Type it again without them."));
          else resolve(value);
          return;
        }
        if (char === "\u0003") {
          input.setRawMode(false);
          process.stderr.write("\n");
          process.exit(130);
        }
        // By code point, so a backspace never leaves half an emoji behind.
        if (char === "\u007f" || char === "\b") value = Array.from(value).slice(0, -1).join("");
        // Ctrl-U clears the line; other control characters are not text.
        else if (char === "\u0015") value = "";
        else if (char < " ") sawControl = true;
        else {
          value += char;
          if (echo) process.stderr.write(char);
        }
      }
    };
    input.on("data", onData);
    input.once("end", onClosed);
    input.once("close", onClosed);
    input.once("error", onClosed);
  });

/** An empty variable counts as not set: it must never stand in for a password. */
const fromEnvironment = (name: string): string | undefined => process.env[name] || undefined;

const setVariable = (name: string) => `set ${name}`;

const readPassword = async (label = "Password: "): Promise<string> =>
  fromEnvironment("NETWORK_WALLET_CORE_PASSWORD") ?? promptHidden(label, setVariable("NETWORK_WALLET_CORE_PASSWORD"));

const readNewPassword = async (envName: string): Promise<string> => {
  const fromEnv = fromEnvironment(envName);
  const password = fromEnv ?? (await promptHidden("New password: ", setVariable(envName)));
  if (Array.from(password).length < SEED_VAULT_PASSWORD_MINIMUM_LENGTH) {
    fail(`The password must be at least ${SEED_VAULT_PASSWORD_MINIMUM_LENGTH} characters.`);
  }
  if (fromEnv === undefined && (await promptHidden("Repeat new password: ", setVariable(envName))) !== password) {
    fail("The passwords do not match.");
  }
  return password;
};

/** Escaped like everything else shown: a \\u escape inside a JSON string parses back to the same text. */
const printJson = (value: unknown) => process.stdout.write(`${printable(JSON.stringify(value, null, 2))}\n`);

/**
 * JSON text from a file or a pipe; a BOM added by a text editor is not part
 * of it. An object with one key twice is refused: of two "Amount" lines
 * only the last would be signed.
 */
const parseJson = parseJsonStrict;

/** Most positional arguments each command takes; more is refused instead of ignored. */
const ARGUMENTS: Record<string, number> = {
  "change-password": 1,
  "export-backup": 1,
  generate: 0,
  import: 0,
  "import-backup": 1,
  list: 0,
  remove: 1,
  reveal: 1,
  "sign-message": 2,
  "sign-tx": 2,
  "verify-message": 1,
};

/** The options each command reads; any other is refused, so a misplaced one is never silently ignored. */
const OPTIONS: Record<string, readonly string[]> = {
  "change-password": [],
  "export-backup": ["out"],
  generate: ["algorithm"],
  import: ["algorithm", "overwrite", "type"],
  "import-backup": ["overwrite"],
  list: [],
  remove: ["yes"],
  reveal: ["yes"],
  "sign-message": [],
  "sign-tx": ["max-fee", "require-silent-warnings", "yes"],
  "verify-message": ["address"],
};

/** Bits every transaction type shares. */
const GLOBAL_FLAGS: Record<string, number> = { tfFullyCanonicalSig: 0x80000000, tfInnerBatchTxn: 0x40000000 };

/**
 * `Flags` with the names of its bits, taken from the flag list of this
 * transaction type only (a number means different things in different
 * types). Bits without a name are listed as such, never dropped.
 */
const describeFlags = (type: unknown, flags: unknown): unknown => {
  if (typeof flags !== "number" || typeof type !== "string" || !Number.isInteger(flags) || flags <= 0) return flags;
  const exported = xrpl as unknown as Record<string, unknown>;
  const own = exported[type === "AccountSet" ? "AccountSetTfFlags" : `${type}Flags`];
  const known: Record<string, unknown> = { ...(typeof own === "object" && own !== null ? own : {}), ...GLOBAL_FLAGS };
  const names: string[] = [];
  let rest = flags;
  for (const [name, bit] of Object.entries(known)) {
    if (typeof bit !== "number" || bit <= 0 || !name.startsWith("tf")) continue;
    // Unsigned arithmetic: the top bit is a flag too.
    if (((flags & bit) >>> 0) === bit >>> 0 && ((rest & bit) >>> 0) !== 0) {
      names.push(name);
      rest = (rest & ~bit) >>> 0;
    }
  }
  if (rest !== 0) names.push(`unnamed 0x${rest.toString(16).toUpperCase().padStart(8, "0")}`);
  return `${String(flags)} (${names.join(", ")})`;
};

/** The transaction as shown for approval: its own flags and those of the transactions inside a Batch, named. */
const forDisplay = (shown: Record<string, unknown>): Record<string, unknown> => {
  const display: Record<string, unknown> = { ...shown, Flags: describeFlags(shown.TransactionType, shown.Flags) };
  if (shown.Flags === undefined) delete display.Flags;
  if (Array.isArray(shown.RawTransactions)) {
    display.RawTransactions = shown.RawTransactions.map((entry: unknown) => {
      const inner = (entry as { RawTransaction?: unknown } | null)?.RawTransaction;
      if (typeof inner !== "object" || inner === null) return entry;
      return { ...(entry as object), RawTransaction: forDisplay(inner as Record<string, unknown>) };
    });
  }
  return display;
};

const parseCommandLine = () => {
  try {
    const parsed = parseArgs({
      allowPositionals: true,
      tokens: true,
      options: {
        address: { type: "string" },
        algorithm: { type: "string" },
        help: { type: "boolean", short: "h" },
        "max-fee": { type: "string" },
        out: { type: "string" },
        overwrite: { type: "boolean" },
        "require-silent-warnings": { type: "boolean" },
        type: { type: "string" },
        vault: { type: "string" },
        yes: { type: "boolean" },
      },
    });
    // The last value would win silently: a wrapper and its caller could then act on different vaults.
    const seen = new Set<string>();
    for (const token of parsed.tokens) {
      if (token.kind !== "option") continue;
      if (seen.has(token.name)) throw new CliError(`Option --${token.name} is given more than once.`);
      seen.add(token.name);
    }
    return parsed;
  } catch (error) {
    if (error instanceof CliError) throw error;
    // parseArgs quotes the offending token, which could be a mistyped secret.
    throw new CliError(`Unknown or incomplete option.\n\n${USAGE}`);
  }
};

const NOT_A_SECRET = {
  hex: "import: not a private key in hex (64 hex digits, optionally with an ED or 00 prefix).",
  mnemonic: "import: not a valid BIP-39 phrase. Only the English word list is supported, with 12 to 24 words.",
  seed: "import: not a family seed (text starting with s, as shown by the wallet that made it).",
  xaman: "import: not valid Secret Numbers (8 groups of 6 digits).",
} as const;

/** Runs library signing code; its own error texts are fixed and safe to print. */
const signing = <T>(run: () => T): T => {
  try {
    return run();
  } catch (error) {
    if (isSeedVaultError(error)) throw error;
    throw new CliError(error instanceof Error ? error.message : "Signing failed.");
  }
};

const main = async () => {
  const { values, positionals } = parseCommandLine();
  const [command, ...args] = positionals;
  if (values.help) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }
  if (command === undefined) return fail(USAGE);
  const most = Object.hasOwn(ARGUMENTS, command) ? ARGUMENTS[command] : undefined;
  // The token itself is not echoed: it could be a secret typed by mistake.
  if (most === undefined) fail(`Unknown command.\n\n${USAGE}`);
  if (args.length > (most as number)) {
    fail(
      command === "import"
        ? "import takes no arguments: a secret is typed at the prompt or piped, never passed on the command line."
        : `${command}: too many arguments.`,
    );
  }
  // Checked before the vault is opened or any input is read.
  const allowed = OPTIONS[command] ?? [];
  for (const name of Object.keys(values)) {
    if (name !== "vault" && name !== "help" && !allowed.includes(name)) fail(`${command}: option --${name} does not apply.`);
  }
  // An empty value is refused, never skipped: a script whose variable is unset must not end up in another vault.
  if (values.vault === "") fail("--vault is empty.");
  if (values.vault === undefined && process.env.NETWORK_WALLET_CORE === "") fail("NETWORK_WALLET_CORE is set but empty.");
  const vaultPath = values.vault ?? process.env.NETWORK_WALLET_CORE ?? join(homedir(), ".network-wallet-core.json");
  const vault = createSeedVault(createFileStore(vaultPath));
  const overwrite = values.overwrite === true;
  const needAddress = (): string => {
    const address = args[0] ?? fail(`${command}: missing <address>.`);
    if (!XRPL_CLASSIC_ADDRESS.test(address)) fail(`${command}: <address> is not a classic XRPL address.`);
    return address;
  };
  const algorithmOption = (): "ed25519" | "secp256k1" | undefined => {
    const algorithm = values.algorithm;
    if (algorithm !== undefined && algorithm !== "ed25519" && algorithm !== "secp256k1") {
      fail("--algorithm must be ed25519 or secp256k1.");
    }
    return algorithm as "ed25519" | "secp256k1" | undefined;
  };

  switch (command) {
    case "generate": {
      const secret = await generateLocalWalletSecret({ algorithm: algorithmOption() ?? "ed25519" });
      try {
        const password = await readNewPassword("NETWORK_WALLET_CORE_PASSWORD");
        printJson(await vault.save(secret, password));
      } finally {
        forgetLocalWalletSecret(secret);
      }
      process.stderr.write("Stored encrypted. Run export-backup and keep the file and the password apart.\n");
      return;
    }
    case "import": {
      const type = values.type;
      if (type !== "seed" && type !== "mnemonic" && type !== "xaman" && type !== "hex") {
        fail("import: --type must be seed, mnemonic, xaman or hex.");
      }
      // Options are checked before anything is read: a script must not wait on a command that will fail anyway.
      const algorithm = algorithmOption();
      if (algorithm !== undefined && type !== "seed") fail("import: --algorithm applies to --type seed only.");
      // Typed: hidden, like a password. Piped: read to the end.
      const text = (process.stdin.isTTY ? await promptHidden("Secret: ", "pipe the secret into import") : await readStdin()).trim();
      // A BIP-39 passphrase changes the account: asked for when typing, from the environment when piping.
      const passphrase =
        type !== "mnemonic"
          ? ""
          : (process.env.NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE ??
            (process.stdin.isTTY
              ? await promptHidden("BIP-39 passphrase (empty for none): ", setVariable("NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE"))
              : ""));
      const input: LocalWalletImportInput =
        type === "mnemonic"
          ? { type, passphrase, value: text.split(/\s+/u) }
          : type === "xaman"
          ? { type, value: text.split(/\s+/u) }
          : type === "seed"
            ? { type, value: text, ...(algorithm === undefined ? {} : { algorithm }) }
            : { type: "hex", value: text };
      let secret: LocalWalletSecret;
      try {
        secret = await createLocalWalletSecret(input);
      } catch (error) {
        // Refused before any password is asked for, and said as what it is: wrong input, not damaged data.
        if (isSeedVaultError(error) && error.code === "invalid-secret") fail(NOT_A_SECRET[input.type]);
        throw error;
      }
      try {
        const password = await readNewPassword("NETWORK_WALLET_CORE_PASSWORD");
        printJson(await vault.save(secret, password, { overwrite }));
      } finally {
        forgetLocalWalletSecret(secret);
      }
      return;
    }
    case "list":
      printJson(await vault.listAddresses());
      return;
    case "sign-tx": {
      const address = needAddress();
      if (!args[1] && process.stdin.isTTY) fail("sign-tx: give the transaction file, or pipe the JSON in.");
      const maxFee = values["max-fee"];
      if (maxFee !== undefined && !/^\d{1,19}$/u.test(maxFee)) fail("--max-fee must be a whole number of drops.");
      const options = {
        maxFeeDrops: maxFee,
        requireSilentWarnings: values["require-silent-warnings"] === true,
      };
      const text = args[1] ? await readTextFile(args[1], "sign-tx") : await readStdin();
      let transaction: PreparedTransaction;
      try {
        transaction = parseJson(text) as PreparedTransaction;
      } catch {
        return fail("sign-tx: the transaction is not valid JSON.");
      }
      // Shown: the transaction as it is encoded and signed (not the input
      // text), every field, with Flags spelled out.
      const shown = forDisplay(signing(() => inspectTransaction(address, transaction, options)));
      process.stderr.write(`Signing for ${address}:\n${printable(JSON.stringify(shown, null, 2))}\n`);
      if (!values.yes) {
        if (!openTerminalAvailable()) fail("sign-tx: no terminal to confirm on; review the transaction above and add --yes.");
        const answer = await promptHidden("Sign this transaction? [y/N] ", "review the transaction above and add --yes", true);
        // Exactly these words: a case-insensitive pattern would also take look-alike letters.
        if (!["y", "yes"].includes(answer.trim().toLowerCase())) fail("Not signed.");
      }
      const password = await readPassword();
      printJson(
        await vault.withWallet(address, password, (wallet) => signing(() => signTransaction(wallet, transaction, options))),
      );
      return;
    }
    case "sign-message": {
      const address = needAddress();
      const message = args[1] ?? fail("sign-message: missing <message>.");
      const password = await readPassword();
      printJson(await vault.withWallet(address, password, (wallet) => signing(() => signMessage(wallet, message))));
      return;
    }
    case "verify-message": {
      const file = args[0] ?? fail("verify-message: missing <json-file>.");
      let signed: Parameters<typeof verifyMessage>[0];
      try {
        signed = parseJson(await readTextFile(file, "verify-message")) as Parameters<typeof verifyMessage>[0];
      } catch {
        // Never echo the parser's message: it quotes the file's first bytes.
        return fail("verify-message: the file is not a readable JSON sign-message result.");
      }
      const valid = verifyMessage(signed, values.address);
      // With the address the signature was checked against: without --address
      // that is only the one the file itself names.
      printJson(valid ? { valid, address: values.address ?? signed.signerAddress, message: signed.message } : { valid });
      if (!valid) process.exitCode = 1;
      return;
    }
    case "change-password": {
      const address = needAddress();
      const oldPassword = await readPassword("Current password: ");
      const newPassword = await readNewPassword("NETWORK_WALLET_CORE_NEW_PASSWORD");
      await vault.changePassword(address, oldPassword, newPassword);
      printJson({ address });
      return;
    }
    case "export-backup": {
      const address = needAddress();
      const out = values.out ?? seedVaultBackupFileName(address);
      // Never replaces an existing file and never follows a planted symlink;
      // the file appears under its name only when it is complete.
      try {
        await writeNewFile(out, `${await vault.exportBackup(address)}\n`);
      } catch (error) {
        if (isSeedVaultError(error)) throw error;
        if ((error as NodeJS.ErrnoException).code === "EEXIST") fail("export-backup: the output file exists; choose another --out.");
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "EXDEV") {
          fail("export-backup: the destination does not support atomic publication with a hard link.");
        }
        fail("export-backup: the output file cannot be written.");
      }
      printJson({ address, file: out });
      return;
    }
    case "import-backup": {
      const file = args[0] ?? fail("import-backup: missing <file>.");
      const text = await readTextFile(file, "import-backup");
      const password = await readPassword();
      printJson(await vault.importBackup(text, password, { overwrite }));
      return;
    }
    case "reveal": {
      const address = needAddress();
      if (!values.yes) fail("reveal prints the secret in clear text; add --yes to confirm.");
      const password = await readPassword();
      // Escaped like all output: a passphrase is shown as a JSON string, where \\u escapes read back the same.
      process.stdout.write(`${printable(await vault.reveal(address, password))}\n`);
      return;
    }
    case "remove": {
      const address = needAddress();
      if (!values.yes) fail("remove deletes the record; make sure you have a backup, then add --yes.");
      await vault.remove(address);
      printJson({ removed: address });
      return;
    }
    default:
      fail(`Unknown command.\n\n${USAGE}`);
  }
};

// The reader of our output went away (`list | head`): stop without a stack
// trace. The status is the one a shell reports for SIGPIPE, and not 0: the
// output, which may be a signed transaction, was not delivered.
const BROKEN_PIPE_STATUS = 141;
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", (error: NodeJS.ErrnoException) => {
    if (error.code === "EPIPE") process.exit(BROKEN_PIPE_STATUS);
    throw error;
  });
}

main().catch((error: unknown) => {
  if (isSeedVaultError(error)) fail(`${error.code}: ${error.message}`);
  if (error instanceof CliError) fail(error.message);
  // Anything else (a system or dependency error) may quote paths or input: only its kind is shown.
  const code = (error as NodeJS.ErrnoException | null)?.code;
  fail(`Unexpected error${typeof code === "string" && /^[A-Z0-9_]{1,40}$/u.test(code) ? ` (${code})` : ""}.`);
});
