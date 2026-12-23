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

// Each transaction type keeps its own fields: these are refused when compiled, as xrpl.js refuses them.
const base = { Fee: "12", Sequence: 1, LastLedgerSequence: 1000 };
// @ts-expect-error No such transaction type.
export const unknownType: PreparedTransaction = { TransactionType: "NoSuchType", ...base };
// @ts-expect-error A Payment needs a Destination.
export const noDestination: PreparedTransaction = { TransactionType: "Payment", Amount: "1", ...base };
// @ts-expect-error Destination is text.
export const wrongFieldType: PreparedTransaction = { TransactionType: "Payment", Destination: 5, Amount: "1", ...base };
// @ts-expect-error A field the type does not have, here a misspelt Amount.
export const unknownField: PreparedTransaction = { TransactionType: "Payment", Destination: ADDRESS, Amount: "1", amount: "999", ...base };
// @ts-expect-error TransactionType is required.
export const noType: PreparedTransaction = { ...base };
export const payment: PreparedTransaction = { TransactionType: "Payment", Destination: ADDRESS, Amount: "1", Memos: [{ Memo: { MemoData: "AB" } }], ...base };
export const loan: PreparedTransaction = { TransactionType: "LoanPay", LoanID: "AB".repeat(32), Amount: "1", ...base };
