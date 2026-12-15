const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

/** Standard (RFC 4648 section 4, padded) base64. */
export const bytesToBase64 = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return globalThis.btoa(binary);
};

/** Strict decoder: null for anything that is not canonical padded base64. */
export const base64ToBytes = (value: string): Uint8Array | null => {
  if (!BASE64_PATTERN.test(value)) return null;
  let binary: string;
  try {
    binary = globalThis.atob(value);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  // atob ignores the unused low bits of the last character ("Ow==" and
  // "Ox==" decode alike); only the canonical spelling is accepted.
  return bytesToBase64(bytes) === value ? bytes : null;
};
