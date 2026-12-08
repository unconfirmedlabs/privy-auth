/**
 * A Sui address as the chain reads it (lowercase, `0x`, padded to 64 hex digits), written here so
 * the core never loads `@unconfirmed/effect-sui` (its BCS, BLAKE2 and base58 stay out of an app's
 * entry). The same result as `@unconfirmed/effect-sui/Address`'s `normalize` for valid addresses.
 */
export const normalizeSuiAddress = (value: string): string => {
  const address = value.toLowerCase();
  return `0x${(address.startsWith('0x') ? address.slice(2) : address).padStart(64, '0')}`;
};

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

/** Whether `value` is a 20-byte `0x`-prefixed EVM address. */
export const isEvmAddress = (value: string): value is `0x${string}` => EVM_ADDRESS_RE.test(value.trim());

/** Normalizes an EVM address to lowercase with a `0x` prefix. */
export const normalizeEvmAddress = (value: string): `0x${string}` => {
  const address = value.trim().toLowerCase();
  return (address.startsWith('0x') ? address : `0x${address}`) as `0x${string}`;
};
