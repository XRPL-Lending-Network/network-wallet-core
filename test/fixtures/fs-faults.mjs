// Loaded into the CLI by its tests (node --import). Makes one thing go wrong
// in the file system at a chosen point; NETWORK_WALLET_CORE_TEST_FAULT says which.
import { appendFileSync } from "node:fs";
import fsp from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";

const fault = process.env.NETWORK_WALLET_CORE_TEST_FAULT;
const open = fsp.open;

if (fault === "frozen-warn") Object.defineProperty(console, "warn", { writable: false });

fsp.open = async (path, flags, mode) => {
  const handle = await open(path, flags, mode);
  // The disk fills up half way through a new file. Lock files are left alone.
  if (fault === "disk-full" && flags === "wx" && !String(path).endsWith(".lock")) {
    const writeFile = handle.writeFile.bind(handle);
    handle.writeFile = async (data, options) => {
      const text = String(data);
      await writeFile(text.slice(0, Math.floor(text.length / 2)), options);
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    };
  }
  // An input file gets three megabytes longer right after its size was read.
  if (fault === "grow" && typeof flags === "number" && String(path).endsWith(".input")) {
    const stat = handle.stat.bind(handle);
    let grown = false;
    handle.stat = async (...args) => {
      const info = await stat(...args);
      if (!grown) appendFileSync(path, " ".repeat(3 * 1024 * 1024));
      grown = true;
      return info;
    };
  }
  return handle;
};

syncBuiltinESMExports();
