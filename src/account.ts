import { Array as Arr, Option, Schema } from 'effect';

import { normalizeEvmAddress } from './address.js';

/**
 * A linked account that is a Privy embedded Sui wallet: `type` `wallet`, `chainType` `sui`, a
 * `walletClientType` that is Privy's (`privy…`) or absent.
 */
const PrivySuiWallet = Schema.Struct({
  type: Schema.Literal('wallet'),
  chainType: Schema.Literal('sui'),
  walletClientType: Schema.optional(Schema.String.check(Schema.isStartingWith('privy'))),
});

/**
 * A linked account that is a Privy embedded EVM wallet: `type` `wallet`, `chainType` `ethereum`, a
 * `walletClientType` that is Privy's (`privy…`) or absent.
 */
const PrivyEvmWallet = Schema.Struct({
  type: Schema.Literal('wallet'),
  chainType: Schema.Literal('ethereum'),
  walletClientType: Schema.optional(Schema.String.check(Schema.isStartingWith('privy'))),
});

/** What is read of a Sui wallet: its address and its encoded public key. */
const WalletFields = Schema.Struct({ address: Schema.String, publicKey: Schema.optional(Schema.String) });

/** What is read of an EVM wallet: its 20-byte `0x` address and optional Privy wallet id. */
const EvmWalletFields = Schema.Struct({
  address: Schema.String.check(Schema.isPattern(/^0x[0-9a-fA-F]{40}$/)),
  id: Schema.optional(Schema.String),
});

/** The account's Privy embedded Sui wallet, as Privy lists it (its public key still encoded). */
export type SuiWalletAccount = {
  /** The wallet's Sui address, as Privy gives it. */
  readonly address: string;
  /** The wallet's Ed25519 public key as Privy encodes it (hex or base58); see `walletPublicKey`. */
  readonly publicKey: Option.Option<string>;
};

/** The account's Privy embedded EVM wallet, as Privy lists it. */
export type EvmWalletAccount = {
  /** The wallet's EVM address, normalized lowercase (`0x`, 40 hex digits). */
  readonly address: `0x${string}`;
  /** Privy's wallet ID, when present on the linked account. */
  readonly id: Option.Option<string>;
};

/** The first Privy embedded Sui wallet among `linkedAccounts`, undecoded (the signer's `suiWallet` reads it too). */
const isPrivySuiWallet = Schema.is(PrivySuiWallet);
export const findSuiWallet = (linkedAccounts: ReadonlyArray<unknown>): Option.Option<unknown> => Arr.findFirst(linkedAccounts, (account) => isPrivySuiWallet(account));

/** The first Privy embedded EVM wallet among `linkedAccounts`, undecoded. */
const isPrivyEvmWallet = Schema.is(PrivyEvmWallet);
export const findEvmWallet = (linkedAccounts: ReadonlyArray<unknown>): Option.Option<unknown> => Arr.findFirst(linkedAccounts, (account) => isPrivyEvmWallet(account));

/** The wallet's address and encoded key, if it has an address. */
const decodeWalletFields = Schema.decodeUnknownOption(WalletFields);
export const walletFields = (wallet: unknown): Option.Option<SuiWalletAccount> =>
  Option.map(decodeWalletFields(wallet), ({ address, publicKey }) => ({ address, publicKey: Option.fromUndefinedOr(publicKey) }));

const decodeEvmWalletFields = Schema.decodeUnknownOption(EvmWalletFields);

/**
 * The account's Privy embedded Sui wallet among `linkedAccounts` (Privy's `user.linkedAccounts`),
 * its public key not decoded: what an app needs at boot (the address) without loading
 * `@unconfirmed/effect-sui`. `None` when it has none (or it names no address). To sign, or to
 * check the key against the address, use `suiWallet` from `@unconfirmed/privy-auth/signer`.
 */
export const suiWalletAccount = (linkedAccounts: ReadonlyArray<unknown>): Option.Option<SuiWalletAccount> =>
  Option.flatMap(findSuiWallet(linkedAccounts), walletFields);

/**
 * The account's Privy embedded EVM wallet among `linkedAccounts` (Privy's `user.linkedAccounts`).
 * `None` when it has none or its address is not a valid 20-byte `0x` EVM address.
 */
export const evmWalletAccount = (linkedAccounts: ReadonlyArray<unknown>): Option.Option<EvmWalletAccount> =>
  Option.flatMap(findEvmWallet(linkedAccounts), (wallet) =>
    Option.map(decodeEvmWalletFields(wallet), ({ address, id }) => ({
      address: normalizeEvmAddress(address),
      id: Option.fromUndefinedOr(id),
    })),
  );

/** What `emailOf` reads of a Privy user (compatible with both `@privy-io/react-auth`'s `User` and `@unconfirmed/privy-auth/client`'s `PrivyUser`). */
export type UserEmails = {
  readonly email?: { readonly address?: string | null | undefined } | null | undefined;
  readonly google?: { readonly email?: string | null | undefined } | null | undefined;
  readonly apple?: { readonly email?: string | null | undefined } | null | undefined;
  readonly discord?: { readonly email?: string | null | undefined } | null | undefined;
};

/** The email Privy verified for `user`: its email login's, else its Google, Apple, or Discord login's. */
export const emailOf = (user: UserEmails): Option.Option<string> =>
  Option.fromNullishOr(user.email?.address ?? user.google?.email ?? user.apple?.email ?? user.discord?.email);
