// Runs the built CLI as a separate process, without a terminal (stdin is a
// pipe), so every prompt must either be satisfied by env/flags or refused.
// Only throwaway keys and passwords.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { ECDSA, Wallet } from "xrpl";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const PASSWORD = "cli test password";
const root = fileURLToPath(new URL("..", import.meta.url));
// Inside the repository so the build resolves the package's node_modules.
mkdirSync(join(root, ".test-build"), { recursive: true });
const outDir = mkdtempSync(join(root, ".test-build", "cli-"));
const cli = join(outDir, "cli.js");

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** Injects a fault inside the CLI process (see test/fixtures/fs-faults.mjs). */
const withFault = (fault: "disk-full" | "frozen-warn" | "grow") => ({
  env: { NETWORK_WALLET_CORE_TEST_FAULT: fault },
  nodeArgs: ["--import", pathToFileURL(join(root, "test", "fixtures", "fs-faults.mjs")).href],
});

const run = (
  args: string[],
  options: { env?: Record<string, string | undefined>; input?: string; nodeArgs?: string[]; vault: string },
): Run => {
  // NO_PROMPT: the child must never reach for the developer's terminal (it would otherwise open /dev/tty or CONIN$).
  const env: Record<string, string | undefined> = {
    ...process.env,
    NETWORK_WALLET_CORE_PASSWORD: undefined,
    NETWORK_WALLET_CORE_NEW_PASSWORD: undefined,
    NETWORK_WALLET_CORE_NO_PROMPT: "1",
    NETWORK_WALLET_CORE: options.vault,
    ...options.env,
  };
  for (const key of Object.keys(env)) if (env[key] === undefined) delete env[key];
  const result = spawnSync(process.execPath, [...(options.nodeArgs ?? []), cli, ...args], {
    cwd: join(options.vault, ".."),
    encoding: "utf8",
    env: env as NodeJS.ProcessEnv,
    input: options.input ?? "",
    timeout: 60_000,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
};

const newVault = () => join(mkdtempSync(join(tmpdir(), "network-wallet-core-cli-")), "vault.json");
const withPassword = { NETWORK_WALLET_CORE_PASSWORD: PASSWORD };

beforeAll(() => {
  const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
  execFileSync(process.execPath, [tsc, "-p", join(root, "tsconfig.build.json"), "--outDir", outDir], { cwd: root });
}, 120_000);

afterAll(() => {
  rmSync(outDir, { recursive: true, force: true });
});

const fixedSeed = () => Wallet.fromEntropy(new Uint8Array(16).fill(31), { algorithm: ECDSA.ed25519 });

describe("cli", () => {
  it("prints help and exits 0", () => {
    const result = run(["--help"], { vault: newVault() });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("Usage: network-wallet-core");
  });

  it("imports a piped secret, lists it and never echoes the secret", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    const result = run(["import", "--type", "seed"], { env: withPassword, input: `${wallet.seed}\n`, vault });
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual({ address: wallet.classicAddress });
    expect(result.stdout + result.stderr).not.toContain(wallet.seed);
    expect(readFileSync(vault, "utf8")).not.toContain(wallet.seed);
    expect(JSON.parse(run(["list"], { vault }).stdout)).toEqual([wallet.classicAddress]);
  });

  it("refuses a short password from the environment", () => {
    const result = run(["generate"], { env: { NETWORK_WALLET_CORE_PASSWORD: "short" }, vault: newVault() });
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/at least 8/u);
  });

  it("fails cleanly with a wrong password and without a terminal to ask", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const wrong = run(["reveal", wallet.classicAddress, "--yes"], { env: { NETWORK_WALLET_CORE_PASSWORD: "wrong password!" }, vault });
    expect(wrong.status).toBe(1);
    expect(wrong.stderr).toMatch(/^decrypt-failed/mu);
    const noTerminal = run(["reveal", wallet.classicAddress, "--yes"], { env: { NETWORK_WALLET_CORE_PASSWORD: undefined }, vault });
    expect(noTerminal.status).toBe(1);
    expect(noTerminal.stdout).toBe("");
    expect(noTerminal.stderr).toMatch(/^No terminal to read from/u);
    // An empty variable is not a password.
    const empty = run(["reveal", wallet.classicAddress, "--yes"], { env: { NETWORK_WALLET_CORE_PASSWORD: "" }, vault });
    expect(empty.stderr).toMatch(/^No terminal to read from/u);
  });

  it("needs --yes for reveal and remove, and reports a missing address on remove", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const reveal = run(["reveal", wallet.classicAddress], { env: withPassword, vault });
    expect(reveal.status).toBe(1);
    expect(reveal.stdout).toBe("");
    expect(run(["reveal", wallet.classicAddress, "--yes"], { env: withPassword, vault }).stdout.trim()).toBe(wallet.seed);
    expect(run(["remove", wallet.classicAddress], { vault }).status).toBe(1);
    expect(run(["remove", "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY", "--yes"], { vault }).stderr).toMatch(/^not-found/mu);
    expect(run(["remove", wallet.classicAddress, "--yes"], { vault }).status).toBe(0);
  });

  it("shows the whole transaction, needs confirmation, and signs with --yes", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const tx = JSON.stringify({
      TransactionType: "Payment",
      Destination: "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY",
      Amount: "1000",
      SendMax: "100000000000",
      DestinationTag: 7,
      Flags: 131072,
      Fee: "12",
      Sequence: 1,
      LastLedgerSequence: 50,
    });
    const unconfirmed = run(["sign-tx", wallet.classicAddress], { env: withPassword, input: tx, vault });
    expect(unconfirmed.status).toBe(1);
    expect(unconfirmed.stdout).toBe("");
    expect(unconfirmed.stderr).toMatch(/no terminal to confirm on; review the transaction above and add --yes/u);
    for (const shown of ["SendMax", "DestinationTag", "tfPartialPayment"]) expect(unconfirmed.stderr).toContain(shown);
    const signed = run(["sign-tx", wallet.classicAddress, "--yes"], { env: withPassword, input: tx, vault });
    expect(signed.status).toBe(0);
    expect(JSON.parse(signed.stdout).tx_blob).toMatch(/^[0-9A-F]+$/u);
    const tooExpensive = run(["sign-tx", wallet.classicAddress, "--yes"], {
      env: withPassword,
      input: tx.replace('"Fee":"12"', '"Fee":"2000000"'),
      vault,
    });
    expect(tooExpensive.status).toBe(1);
    expect(tooExpensive.stderr).toMatch(/exceeds/u);
  });

  it("requires warning suppression when requested", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    const input = JSON.stringify({ TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 50 });
    const result = run(["sign-tx", wallet.classicAddress, "--yes", "--require-silent-warnings"], {
      ...withFault("frozen-warn"),
      input,
      vault,
    });
    expect(result.status).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toMatch(/Cannot suppress xrpl.js warnings/u);
    expect(result.stderr).not.toContain("Signing for");
  });

  it("exports a backup once, with mode 0600, and imports it into another vault", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const out = join(vault, "..", "backup.json");
    expect(run(["export-backup", wallet.classicAddress, "--out", out], { vault }).status).toBe(0);
    expect(existsSync(out)).toBe(true);
    if (process.platform !== "win32") expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(readdirSync(join(vault, "..")).sort()).toEqual(["backup.json", "vault.json"]);
    const exported = readFileSync(out, "utf8");
    const again = run(["export-backup", wallet.classicAddress, "--out", out], { vault });
    expect(again.status).toBe(1);
    expect(again.stderr).toMatch(/exists/u);
    expect(readFileSync(out, "utf8")).toBe(exported);
    expect(readdirSync(join(vault, "..")).sort()).toEqual(["backup.json", "vault.json"]);
    const other = newVault();
    expect(JSON.parse(run(["import-backup", out], { env: withPassword, vault: other }).stdout)).toEqual({
      address: wallet.classicAddress,
    });
  });

  it("does not echo untrusted input in error messages", () => {
    const vault = newVault();
    const seedLike = fixedSeed().seed!;
    const file = join(vault, "..", "not-json.txt");
    writeFileSync(file, seedLike);
    const verify = run(["verify-message", file], { vault });
    expect(verify.status).toBe(1);
    expect(verify.stderr).not.toContain(seedLike.slice(0, 6));
    const unknown = run([seedLike], { vault });
    expect(unknown.status).toBe(1);
    expect(unknown.stderr).not.toContain(seedLike);
  });
  it("shows what is encoded, not the input text, and never raw control characters", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const base = { TransactionType: "Payment", Destination: "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY", Amount: "99000000000", Fee: "12", Sequence: 1, LastLedgerSequence: 50 };
    // Decoy keys the encoder would skip: refused, with a fixed message.
    const decoy = run(["sign-tx", wallet.classicAddress, "--yes"], {
      env: withPassword,
      input: JSON.stringify({ ...base, "\u200bAmount": "10", x: "\u009b2J" }),
      vault,
    });
    expect(decoy.status).toBe(1);
    expect(decoy.stdout).toBe("");
    expect(decoy.stderr).toMatch(/would not carry as written/u);
    // A hostile value never reaches the terminal, neither in the summary nor in the error.
    const hostile = run(["sign-tx", wallet.classicAddress, "--yes"], {
      env: withPassword,
      input: JSON.stringify({ ...base, Amount: "\u001b[2JUNTRUSTED" }),
      vault,
    });
    expect(hostile.status).toBe(1);
    expect(hostile.stderr).not.toMatch(/UNTRUSTED|[^\x20-\x7E\r\n]/u);
    // The summary is the encoded form: an X-address is shown expanded.
    const xDestination = "XV5sbjUmgPpvXv4ixFWZ5ptAYZ6PD2mQRyZVn8PjoWyTavP"; // rPEPPER... with tag 2
    const shown = run(["sign-tx", wallet.classicAddress], { env: withPassword, input: JSON.stringify({ ...base, Destination: xDestination }), vault });
    expect(shown.stderr).toContain("rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY");
    expect(shown.stderr).toContain("DestinationTag");
    expect(shown.stderr).not.toContain(xDestination);
  });

  it("refuses surplus arguments, secrets on the command line and malformed addresses", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    const surplus = run(["list", "extra"], { vault });
    expect(surplus.status).toBe(1);
    expect(surplus.stderr).toMatch(/too many arguments/u);
    const onArgv = run(["import", "--type", "seed", wallet.seed!], { env: withPassword, vault });
    expect(onArgv.status).toBe(1);
    expect(onArgv.stderr).toMatch(/never passed on the command line/u);
    expect(onArgv.stderr).not.toContain(wallet.seed);
    expect(existsSync(vault)).toBe(false);
    const badAddress = run(["reveal", "\u001b[2Jnot-an-address", "--yes"], { env: withPassword, vault });
    expect(badAddress.status).toBe(1);
    expect(badAddress.stderr).toMatch(/not a classic XRPL address/u);
    expect(badAddress.stderr).not.toMatch(/\u001b/u);
    const badOption = run(["list", `--${wallet.seed}`], { vault });
    expect(badOption.status).toBe(1);
    expect(badOption.stderr).not.toContain(wallet.seed);
    const missing = run(["import-backup", join(vault, "..", wallet.seed!)], { env: withPassword, vault });
    expect(missing.status).toBe(1);
    expect(missing.stderr).toMatch(/cannot be opened/u);
    expect(missing.stderr).not.toContain(wallet.seed);
  });

  it("changes the password, signs and verifies a message, and applies --algorithm and --max-fee", () => {
    const vault = newVault();
    const seed = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"; // published "masterpassphrase" seed
    const imported = run(["import", "--type", "seed", "--algorithm", "ed25519"], { env: withPassword, input: seed, vault });
    const address = (JSON.parse(imported.stdout) as { address: string }).address;
    expect(address).toBe(Wallet.fromSeed(seed).classicAddress);
    expect(run(["import", "--type", "hex", "--algorithm", "ed25519"], { env: withPassword, input: "00", vault }).stderr).toMatch(/--type seed only/u);
    expect(run(["generate", "--algorithm", "rsa"], { env: withPassword, vault }).stderr).toMatch(/--algorithm must be/u);

    const next = "another cli password";
    expect(run(["change-password", address], { env: { ...withPassword, NETWORK_WALLET_CORE_NEW_PASSWORD: "short" }, vault }).stderr).toMatch(/at least 8/u);
    expect(run(["change-password", address], { env: { ...withPassword, NETWORK_WALLET_CORE_NEW_PASSWORD: next }, vault }).status).toBe(0);
    expect(run(["reveal", address, "--yes"], { env: withPassword, vault }).stderr).toMatch(/^decrypt-failed/mu);
    const withNext = { NETWORK_WALLET_CORE_PASSWORD: next };

    const signed = run(["sign-message", address, "hello world"], { env: withNext, vault });
    expect(signed.status).toBe(0);
    const file = join(vault, "..", "signed.json");
    writeFileSync(file, signed.stdout);
    // The answer names the address the signature was checked against, and the text.
    expect(JSON.parse(run(["verify-message", file], { vault }).stdout)).toEqual({ valid: true, address, message: "hello world" });
    expect(JSON.parse(run(["verify-message", file, "--address", address], { vault }).stdout)).toMatchObject({ valid: true, address });
    writeFileSync(file, `\uFEFF${signed.stdout}`);
    expect(JSON.parse(run(["verify-message", file], { vault }).stdout)).toMatchObject({ valid: true });
    const wrong = run(["verify-message", file, "--address", "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY"], { vault });
    expect(wrong.status).toBe(1);
    expect(JSON.parse(wrong.stdout)).toEqual({ valid: false });

    const tx = JSON.stringify({ TransactionType: "AccountSet", Fee: "2000000", Sequence: 1, LastLedgerSequence: 50 });
    expect(run(["sign-tx", address, "--yes"], { env: withNext, input: tx, vault }).stderr).toMatch(/exceeds/u);
    expect(run(["sign-tx", address, "--yes", "--max-fee", "lots"], { env: withNext, input: tx, vault }).stderr).toMatch(/--max-fee must be/u);
    expect(run(["sign-tx", address, "--yes", "--max-fee", "2000000"], { env: withNext, input: tx, vault }).status).toBe(0);
  });
  it("escapes what it prints on stdout too, and fails without a command", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const message = "pay \u202E000,1\u202C \u009B2J caf\u00E9";
    const signed = run(["sign-message", wallet.classicAddress, message], { env: withPassword, vault });
    expect(signed.status).toBe(0);
    expect(signed.stdout).toMatch(/^[\x20-\x7E\r\n]+$/u);
    expect((JSON.parse(signed.stdout) as { message: string }).message).toBe(message);
    const none = run([], { vault });
    expect(none.status).toBe(1);
    expect(none.stdout).toBe("");
    expect(none.stderr).toContain("Usage: network-wallet-core");
  });

  it("takes a mnemonic's passphrase from the environment when the words are piped", () => {
    const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const plain = run(["import", "--type", "mnemonic"], { env: withPassword, input: words, vault: newVault() });
    const vault = newVault();
    const withPassphrase = run(["import", "--type", "mnemonic"], {
      env: { ...withPassword, NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE: "TREZOR" },
      input: words,
      vault,
    });
    const address = (JSON.parse(withPassphrase.stdout) as { address: string }).address;
    expect(address).not.toBe((JSON.parse(plain.stdout) as { address: string }).address);
    expect(run(["reveal", address, "--yes"], { env: withPassword, vault }).stdout.trim()).toBe(`${words}\npassphrase: "TREZOR"`);
    // A passphrase with display-control characters is shown escaped, and reads back the same.
    const hostileVault = newVault();
    const passphrase = "caf\u00E9 \u202Eevil\u202C \u009B2J";
    const hostile = run(["import", "--type", "mnemonic"], {
      env: { ...withPassword, NETWORK_WALLET_CORE_MNEMONIC_PASSPHRASE: passphrase },
      input: words,
      vault: hostileVault,
    });
    const shown = run(["reveal", (JSON.parse(hostile.stdout) as { address: string }).address, "--yes"], { env: withPassword, vault: hostileVault });
    expect(shown.stdout).toMatch(/^[\x20-\x7E\r\n]+$/u);
    expect(JSON.parse(shown.stdout.split("passphrase: ")[1]!)).toBe(passphrase);
  });

  it("leaves no backup file behind when the disk fills up half way", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const out = join(vault, "..", "backup.json");
    const fault = withFault("disk-full");
    const failed = run(["export-backup", wallet.classicAddress, "--out", out], { ...fault, vault });
    expect(failed.status).toBe(1);
    expect(failed.stderr).toMatch(/the output file cannot be written/u);
    expect(readdirSync(join(vault, "..")).sort()).toEqual(["vault.json"]);
    // The name is free, so the export can be repeated as it is.
    expect(run(["export-backup", wallet.classicAddress, "--out", out], { vault }).status).toBe(0);
    expect(run(["import-backup", out], { env: withPassword, vault: newVault() }).status).toBe(0);
  });

  it("stops reading an input file that grows after its size was checked", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const out = join(vault, "..", "backup.json");
    run(["export-backup", wallet.classicAddress, "--out", out], { vault });
    const file = join(vault, "..", "backup.input");
    const fault = withFault("grow");
    for (const command of [["import-backup", file], ["sign-tx", wallet.classicAddress, file, "--yes"]]) {
      writeFileSync(file, readFileSync(out));
      const grown = run(command, { env: { ...withPassword, ...fault.env }, nodeArgs: fault.nodeArgs, vault: newVault() });
      expect(statSync(file).size).toBeGreaterThan(3 * 1024 * 1024);
      expect(grown.status).toBe(1);
      expect(grown.stderr).toMatch(/the file is not a regular file of a sane size/u);
    }
    // The same file is read when it stays as it is.
    writeFileSync(file, readFileSync(out));
    expect(run(["import-backup", file], { env: withPassword, vault: newVault() }).status).toBe(0);
  });

  it.skipIf(process.platform === "win32")("refuses a FIFO as an input file without waiting for a writer", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const fifo = join(vault, "..", "fifo");
    execFileSync("mkfifo", [fifo]);
    for (const command of [["import-backup", fifo], ["sign-tx", wallet.classicAddress, fifo, "--yes"]]) {
      // A process that waits for the FIFO is stopped by the timeout of run, and then has no exit status.
      const result = run(command, { env: withPassword, vault });
      expect(result.status).toBe(1);
      expect(result.stderr).toMatch(/the file is not a regular file of a sane size/u);
    }
  });

  it("reads a transaction file saved with a BOM", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const file = join(vault, "..", "tx.json");
    writeFileSync(file, `\uFEFF${JSON.stringify({ TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 50 })}`);
    expect(run(["sign-tx", wallet.classicAddress, file, "--yes"], { env: withPassword, vault }).status).toBe(0);
  });

  it("refuses input larger than a megabyte, by name", () => {
    const big = run(["import", "--type", "seed"], { env: withPassword, input: "s".repeat(1024 * 1024 + 1), vault: newVault() });
    expect(big.status).toBe(1);
    expect(big.stderr).toMatch(/The input is too large/u);
  });

  it("refuses an option the command does not read, and a repeated option", () => {
    const vault = newVault();
    const out = join(vault, "..", "addresses.json");
    const misplaced = run(["list", "--out", out], { vault });
    expect(misplaced.status).toBe(1);
    expect(misplaced.stderr).toMatch(/list: option --out does not apply/u);
    expect(existsSync(out)).toBe(false);
    expect(run(["list", "--algorithm", "unknown"], { vault }).stderr).toMatch(/option --algorithm does not apply/u);
    for (const args of [["--vault", vault, "list", "--vault", join(vault, "..", "other.json")], [`--vault=${vault}`, "list", `--vault=${vault}`]]) {
      const twice = run(args, { vault });
      expect(twice.status).toBe(1);
      expect(twice.stderr).toMatch(/Option --vault is given more than once/u);
    }
    expect(run(["list"], { vault }).status).toBe(0);
  });

  it("reports a bad option before it reads the secret or the transaction", () => {
    const vault = newVault();
    // The input is what would be diagnosed if it were read first.
    const mnemonic = run(["import", "--type", "mnemonic", "--algorithm", "ed25519"], { env: withPassword, input: "not a phrase", vault });
    expect(mnemonic.stderr).toMatch(/--algorithm applies to --type seed only/u);
    const seed = run(["import", "--type", "seed", "--algorithm", "unknown"], { env: withPassword, input: "not a seed", vault });
    expect(seed.stderr).toMatch(/--algorithm must be ed25519 or secp256k1/u);
    const fee = run(["sign-tx", fixedSeed().classicAddress, "--max-fee", "1.0"], { env: withPassword, input: "not json", vault });
    expect(fee.stderr).toMatch(/--max-fee must be a whole number of drops/u);
  });

  it("names the word list when a mnemonic is not English", () => {
    const spanish = "abaco abaco abaco abaco abaco abaco abaco abaco abaco abaco abaco abierto";
    const result = run(["import", "--type", "mnemonic"], { env: withPassword, input: spanish, vault: newVault() });
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/Only the English word list is supported/u);
    expect(result.stderr).not.toContain("abaco");
  });

  it("names lending flags, also inside a batch, and never drops a bit it cannot name", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const base = { Account: wallet.classicAddress, Fee: "12", Sequence: 1, LastLedgerSequence: 1000 };
    const id = "AB".repeat(32);
    const preview = (transaction: Record<string, unknown>) =>
      run(["sign-tx", wallet.classicAddress], { env: withPassword, input: JSON.stringify(transaction), vault }).stderr;
    expect(preview({ ...base, TransactionType: "LoanSet", LoanBrokerID: id, PrincipalRequested: "1000", Flags: 65536 })).toContain(
      '"Flags": "65536 (tfLoanOverpayment)"',
    );
    expect(preview({ ...base, TransactionType: "LoanPay", LoanID: id, Amount: "1000", Flags: 65536 })).toContain('"Flags": "65536 (tfLoanOverpayment)"');
    expect(preview({ ...base, TransactionType: "AccountSet", Flags: 65536 })).toContain('"Flags": "65536 (tfRequireDestTag)"');
    expect(preview({ ...base, TransactionType: "TicketCreate", TicketCount: 1, Flags: 4 })).toContain('"Flags": "4 (unnamed 0x00000004)"');
    const inner = (Flags: number, Sequence: number) => ({
      RawTransaction: { TransactionType: "LoanPay", Account: wallet.classicAddress, LoanID: id, Amount: "1000", Fee: "0", SigningPubKey: "", Sequence, Flags },
    });
    const batch = preview({ ...base, TransactionType: "Batch", Flags: 65536, RawTransactions: [inner(1073872896, 2), inner(1074003968, 3)] });
    expect(batch).toContain('"Flags": "65536 (tfAllOrNothing)"');
    expect(batch).toMatch(/"Flags": "1073872896 \((?=[^)]*tfLoanFullPayment)(?=[^)]*tfInnerBatchTxn)[^)]*\)"/u);
    expect(batch).toMatch(/"Flags": "1074003968 \((?=[^)]*tfLoanLatePayment)(?=[^)]*tfInnerBatchTxn)[^)]*\)"/u);
  });

  it("refuses an empty vault path, on the command line and in the environment", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    for (const args of [["remove", wallet.classicAddress, "--yes", "--vault", ""], ["remove", wallet.classicAddress, "--yes", "--vault="]]) {
      const result = run(args, { env: withPassword, vault });
      expect(result.status).toBe(1);
      expect(result.stderr).toMatch(/--vault is empty/u);
    }
    const unset = run(["list"], { env: { NETWORK_WALLET_CORE: "" }, vault });
    expect(unset.status).toBe(1);
    expect(unset.stderr).toMatch(/NETWORK_WALLET_CORE is set but empty/u);
    expect(JSON.parse(run(["list"], { vault }).stdout)).toEqual([wallet.classicAddress]);
  });

  it("says what is wrong with a secret that is not one, before it asks for a password", () => {
    const vault = newVault();
    const wrong: Array<[string, string, RegExp]> = [
      ["seed", "sn0PBrXtMeMyMHUVTgbuqAfg1SUTb", /not a family seed/u],
      ["hex", "ABCD", /not a private key in hex/u],
      ["xaman", "1 2 3", /not valid Secret Numbers/u],
      ["mnemonic", "abandon abandon abandon", /not a valid BIP-39 phrase/u],
    ];
    for (const [type, input, message] of wrong) {
      // No password in the environment: reaching the password step would fail with another message.
      const result = run(["import", "--type", type], { input, vault });
      expect(result.status).toBe(1);
      expect(result.stderr).toMatch(message);
      expect(result.stderr).not.toContain(input);
      expect(result.stderr).not.toMatch(/damaged|No terminal/u);
    }
    expect(JSON.parse(run(["list"], { vault }).stdout)).toEqual([]);
  });

  it("names the variable that is missing", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const change = run(["change-password", wallet.classicAddress], { env: withPassword, vault });
    expect(change.status).toBe(1);
    expect(change.stderr).toMatch(/set NETWORK_WALLET_CORE_NEW_PASSWORD\./u);
    const reveal = run(["reveal", wallet.classicAddress, "--yes"], { vault });
    expect(reveal.stderr).toMatch(/set NETWORK_WALLET_CORE_PASSWORD\./u);
    expect(reveal.stdout).toBe("");
  });

  it("refuses --overwrite for generate, which never replaces a record", () => {
    const vault = newVault();
    const result = run(["generate", "--overwrite"], { env: withPassword, vault });
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/generate: option --overwrite does not apply/u);
    expect(existsSync(vault)).toBe(false);
  });

  it("refuses a transaction file that names a field twice", () => {
    const vault = newVault();
    const wallet = fixedSeed();
    run(["import", "--type", "seed"], { env: withPassword, input: wallet.seed!, vault });
    const text = `{"TransactionType":"Payment","Account":"${wallet.classicAddress}","Destination":"rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY","Amount":"1","Fee":"12","Sequence":1,"LastLedgerSequence":9,"Amount":"1000000000"}`;
    const result = run(["sign-tx", wallet.classicAddress, "--yes"], { env: withPassword, input: text, vault });
    expect(result.status).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toMatch(/not valid JSON/u);
    const once = run(["sign-tx", wallet.classicAddress, "--yes"], { env: withPassword, input: text.replace('"Amount":"1",', ""), vault });
    expect(once.status).toBe(0);
  });

  it("stops without a stack trace when the reader of its output goes away", async () => {
    // Enough addresses to overflow a pipe buffer, so the write meets the closed pipe.
    const records: Record<string, unknown> = {};
    const container = (JSON.parse(readFileSync(join(root, "test", "fixtures", "backup-v1.json"), "utf8")) as { container: unknown }).container;
    for (let index = 0; index < 6000; index += 1) {
      const entropy = new Uint8Array(16);
      new DataView(entropy.buffer).setUint32(0, index + 1);
      records[Wallet.fromEntropy(entropy, { algorithm: ECDSA.ed25519 }).classicAddress] = container;
    }
    const vault = newVault();
    writeFileSync(vault, JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records }));
    const child = spawn(process.execPath, [cli, "list"], {
      env: { ...process.env, NETWORK_WALLET_CORE: vault, NETWORK_WALLET_CORE_NO_PROMPT: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout.destroy();
    let stderr = "";
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    const status = await new Promise<number | null>((resolve) => child.on("close", (code) => resolve(code)));
    expect(stderr).toBe("");
    // Not 0: the output was not delivered.
    expect(status).toBe(141);
  });
});

describe("file store across processes", () => {
  const WRITER = `
import { readFileSync } from "node:fs";
import { createFileStore } from "./node.js";
const [vault, address, fixture, ms] = process.argv.slice(2);
const container = JSON.parse(readFileSync(fixture, "utf8")).container;
const store = createFileStore(vault);
const end = Date.now() + Number(ms);
const result = { failed: 0, slowest: 0, writes: 0 };
while (Date.now() < end) {
  const started = Date.now();
  try {
    await store.overwrite({ address, container });
    result.writes += 1;
  } catch {
    result.failed += 1;
  }
  result.slowest = Math.max(result.slowest, Date.now() - started);
}
console.log(JSON.stringify(result));
`;

  it("lets two processes that write in a loop take turns", async () => {
    const fixture = join(root, "test", "fixtures", "backup-v1.json");
    const container = (JSON.parse(readFileSync(fixture, "utf8")) as { container: unknown }).container;
    const addressOf = (index: number) => {
      const entropy = new Uint8Array(16);
      new DataView(entropy.buffer).setUint32(0, index + 1);
      return Wallet.fromEntropy(entropy, { algorithm: ECDSA.ed25519 }).classicAddress;
    };
    // Enough records that a write holds the lock far longer than the moment between two writes.
    const records: Record<string, unknown> = {};
    for (let index = 0; index < 1500; index += 1) records[addressOf(index)] = container;
    const vault = newVault();
    writeFileSync(vault, JSON.stringify({ format: "xrpl-seed-vault-file", version: 1, records }));
    const writer = join(outDir, "loop-writer.mjs");
    writeFileSync(writer, WRITER);
    const loop = (index: number) =>
      new Promise<{ failed: number; slowest: number; writes: number }>((resolve, reject) => {
        const child = spawn(process.execPath, [writer, vault, addressOf(index), fixture, "6000"], { stdio: ["ignore", "pipe", "inherit"] });
        let output = "";
        child.stdout.on("data", (chunk: Buffer) => (output += chunk.toString("utf8")));
        child.on("error", reject);
        child.on("close", () => {
          try {
            resolve(JSON.parse(output) as { failed: number; slowest: number; writes: number });
          } catch (error) {
            reject(error as Error);
          }
        });
      });
    const results = await Promise.all([loop(0), loop(1)]);
    for (const result of results) {
      expect(result.failed).toBe(0);
      expect(result.writes).toBeGreaterThan(2);
      // Without a turn for the writer that waits, one of the two is kept out for most of the run.
      expect(result.slowest).toBeLessThan(2_500);
    }
  });
});
