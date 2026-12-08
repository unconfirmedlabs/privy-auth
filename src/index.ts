/**
 * `@unconfirmed/privy-auth`: pure-Effect Privy authentication primitives without React and without
 * `@unconfirmed/effect-sui` (Privy is imported as types only), so it can load in an app's entry.
 * Browser client is `@unconfirmed/privy-auth/client`; Sui signing is `@unconfirmed/privy-auth/signer`;
 * server token verification is `@unconfirmed/privy-auth/server`.
 */
export {
  emailOf,
  evmWalletAccount,
  type EvmWalletAccount,
  suiWalletAccount,
  type SuiWalletAccount,
  type UserEmails,
} from './account.js';
export { isEvmAddress, normalizeEvmAddress, normalizeSuiAddress } from './address.js';
export { privyConfig, type PrivyConfigOptions } from './config.js';
export {
  type Eip712Domain,
  eip712DomainFields,
  type Eip712Field,
  type Eip712TypedData,
  type NormalizedEip712TypedData,
  normalizeEip712TypedData,
} from './eip712.js';
export {
  Cancelled,
  CodeNotSent,
  isSignedOutRefresh,
  MethodDisabled,
  NotAllowed,
  PrivyCallFailed,
  PrivyFailure,
  privyFailure,
  type PrivyStep,
  Refused,
  TooManyTries,
  Unreachable,
  WrongCode,
} from './failure.js';
export { type OAuthProvider, oauthReturnPending, PRIVY_OAUTH_PARAMS } from './oauth.js';
export { jwtEnd, namesEvmWallet, namesWallet } from './token.js';
