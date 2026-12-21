// Compiled against the built package the way a server project sees it:
// no DOM library, declaration files checked. Run with `npm run typecheck:consumer`.
import {
  createFileStore,
  createSeedVault,
  createVaultSigner,
  inspectTransaction,
  type PreparedTransaction,
} from "network-wallet-core/node";

const ADDRESS = "rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY";
const vault = createSeedVault(createFileStore("demo.json"));
const signer = createVaultSigner(vault, ADDRESS, () => "password");

// Account may be left out; the three preparation fields may not.
const prepared: PreparedTransaction = { TransactionType: "AccountSet", Fee: "12", Sequence: 1, LastLedgerSequence: 1000 };
void signer.signTransaction(prepared);
inspectTransaction(ADDRESS, { ...prepared, Account: ADDRESS });

// @ts-expect-error Fee, Sequence and LastLedgerSequence are required.
void signer.signTransaction({ TransactionType: "AccountSet", Account: ADDRESS });
