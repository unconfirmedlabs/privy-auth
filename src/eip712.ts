/**
 * Pure EIP-712 typed-data normalization for Privy's `eth_signTypedData_v4` RPC (embedded wallets
 * require an explicit `EIP712Domain` type definition and JSON-serializable values with no `bigint`).
 */

export interface Eip712Field {
  readonly name: string;
  readonly type: string;
}

export interface Eip712Domain {
  readonly name?: string | undefined;
  readonly version?: string | undefined;
  readonly chainId?: number | bigint | string | undefined;
  readonly verifyingContract?: string | undefined;
  readonly salt?: string | undefined;
}

export interface Eip712TypedData {
  readonly domain: Eip712Domain;
  readonly types: Readonly<Record<string, ReadonlyArray<Eip712Field>>>;
  readonly primaryType: string;
  readonly message: Readonly<Record<string, unknown>>;
}

export interface NormalizedEip712TypedData {
  readonly domain: Readonly<Record<string, unknown>>;
  readonly types: Readonly<Record<string, ReadonlyArray<Eip712Field>>>;
  readonly primaryType: string;
  readonly message: Readonly<Record<string, unknown>>;
}

/** Derives standard `EIP712Domain` type fields in canonical EIP-712 order for the fields present in `domain`. */
export const eip712DomainFields = (domain: Eip712Domain): ReadonlyArray<Eip712Field> => {
  const fields: Eip712Field[] = [];
  if (domain.name !== undefined) fields.push({ name: 'name', type: 'string' });
  if (domain.version !== undefined) fields.push({ name: 'version', type: 'string' });
  if (domain.chainId !== undefined) fields.push({ name: 'chainId', type: 'uint256' });
  if (domain.verifyingContract !== undefined) fields.push({ name: 'verifyingContract', type: 'address' });
  if (domain.salt !== undefined) fields.push({ name: 'salt', type: 'bytes32' });
  return fields;
};

/**
 * Normalizes an `Eip712TypedData` payload for `eth_signTypedData_v4`:
 * - Injects `types.EIP712Domain` when omitted or empty,
 * - Converts any `bigint` values in `domain` or `message` into base-10 strings.
 */
export const normalizeEip712TypedData = (typedData: Eip712TypedData): NormalizedEip712TypedData => {
  const existingDomain = typedData.types.EIP712Domain;
  const hasDomainType = Array.isArray(existingDomain) && existingDomain.length > 0;
  const types = hasDomainType
    ? typedData.types
    : {
        EIP712Domain: eip712DomainFields(typedData.domain),
        ...typedData.types,
      };
  return JSON.parse(
    JSON.stringify(
      {
        domain: typedData.domain,
        types,
        primaryType: typedData.primaryType,
        message: typedData.message,
      },
      (_key, value) => (typeof value === 'bigint' ? value.toString() : value),
    ),
  ) as NormalizedEip712TypedData;
};
