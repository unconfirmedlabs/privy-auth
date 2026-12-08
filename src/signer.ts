/**
 * `@unconfirmed/privy-auth/signer`: the account's Privy embedded Sui wallet as an
 * `@unconfirmed/effect-sui` `Signer`. Its own entry because it loads `@unconfirmed/effect-sui` and
 * `@unconfirmed/effect-bcs` (BLAKE2b, BCS, base58): an app imports it lazily, when the wallet
 * first signs or its key is first checked.
 *
 * Privy supports Sui as a "tier 2" chain: it makes the Ed25519 key and signs a raw 32-byte hash
 * with it (`useSignRawHash`), nothing more. `privySigner`'s `sign` hashes the intent message with
 * BLAKE2b-256, hands that digest to Privy, and serializes the Sui Ed25519 signature
 * (`0x00 || signature || publicKey`) exactly as for a local keypair.
 */
import * as Bcs from '@unconfirmed/effect-bcs/Bcs';
import * as Bytes from '@unconfirmed/effect-bcs/Bytes';
import * as Address from '@unconfirmed/effect-sui/Address';
import * as Ed25519 from '@unconfirmed/effect-sui/Ed25519';
import * as Hash from '@unconfirmed/effect-sui/Hash';
import type * as SignatureScheme from '@unconfirmed/effect-sui/SignatureScheme';
import * as Signer from '@unconfirmed/effect-sui/Signer';
import { Effect, Option, Result, Schema } from 'effect';

import { findSuiWallet, walletFields } from './account.js';
import { normalizeSuiAddress } from './address.js';

/** The account's Sui wallet, its public key checked against its address. */
export type SuiWallet = {
  /** The wallet's address, normalized (`0x`, 64 lowercase hex digits). */
  readonly address: Address.Address;
  readonly publicKey: SignatureScheme.PublicKey;
};

/**
 * The account has a Privy Sui wallet it can't sign with. `reason`: `NoAddress`, `NoPublicKey`,
 * `UnreadablePublicKey` (not one of Privy's encodings), `NotTheAddressKey` (a key, but not the
 * address's).
 */
export class InvalidSuiWallet extends Schema.TaggedError<InvalidSuiWallet>()('InvalidSuiWallet', {
  reason: Schema.Literals(['NoAddress', 'NoPublicKey', 'UnreadablePublicKey', 'NotTheAddressKey']),
}) {
  override get message() {
    return `The account's Sui wallet can't sign: ${this.reason}`;
  }
}

/** Signs a 32-byte digest, hex in and out (`0x…`): Privy's `signRawHash` for the wallet. */
export type SignHash = (hash: `0x${string}`) => Promise<`0x${string}`>;

const ED25519_FLAG_HEX = '00';
const ED25519_SIGNATURE_BYTES = 64;
const ED25519_PUBLIC_KEY_BYTES = 32;

const decodeBase58Key = Schema.decodeUnknownOption(Bcs.Digest);
const encodeDigest = Bcs.encodeSync(Bcs.Digest);

/**
 * A tier-2 wallet's Ed25519 public key as Privy encodes it: hex (with or without `0x`, the
 * 32-byte key, or 33 bytes led by Sui's Ed25519 flag `00`), or base58 of the 32-byte key. The two
 * can't be confused: hex keys are 64 or 66 characters, base58 ones 43 or 44 and never contain
 * `0`. Anything else is `None`.
 */
export const walletPublicKey = (encoded: string): Option.Option<SignatureScheme.PublicKey> => {
  const hex = encoded.replace(/^0x/i, '');
  if (/^[0-9a-f]{64}$/i.test(hex)) return Option.some({ flag: Ed25519.FLAG, bytes: Bytes.fromHex(hex) });
  if (/^[0-9a-f]{66}$/i.test(hex) && hex.startsWith(ED25519_FLAG_HEX)) return Option.some({ flag: Ed25519.FLAG, bytes: Bytes.fromHex(hex.slice(2)) });
  return Option.map(decodeBase58Key(encoded), (digest) => ({ flag: Ed25519.FLAG, bytes: encodeDigest(digest).slice(1) }));
};

/**
 * The account's Privy embedded Sui wallet among `linkedAccounts` (Privy's `user.linkedAccounts`;
 * the same wallet `suiWalletAccount` finds), its public key decoded and checked against its
 * address. Succeeds with `None` when the account has no Privy Sui wallet, `Some` when it has one
 * that can sign; fails with `InvalidSuiWallet` when it has one that can't. A `Result`, so it reads
 * synchronously in render; in an Effect, `yield* Effect.fromResult(suiWallet(accounts))`.
 */
export const suiWallet = (linkedAccounts: ReadonlyArray<unknown>): Result.Result<Option.Option<SuiWallet>, InvalidSuiWallet> => {
  const found = findSuiWallet(linkedAccounts);
  if (Option.isNone(found)) return Result.succeed(Option.none());
  const fields = walletFields(found.value);
  if (Option.isNone(fields)) return Result.fail(new InvalidSuiWallet({ reason: 'NoAddress' }));
  const { address, publicKey: encoded } = fields.value;
  if (Option.isNone(encoded)) return Result.fail(new InvalidSuiWallet({ reason: 'NoPublicKey' }));
  const publicKey = walletPublicKey(encoded.value);
  if (Option.isNone(publicKey)) return Result.fail(new InvalidSuiWallet({ reason: 'UnreadablePublicKey' }));
  const keyAddress = Address.fromPublicKey(publicKey.value.flag, publicKey.value.bytes);
  if (keyAddress !== normalizeSuiAddress(address)) return Result.fail(new InvalidSuiWallet({ reason: 'NotTheAddressKey' }));
  return Result.succeed(Option.some({ address: keyAddress, publicKey: publicKey.value }));
};

/**
 * The wallet as an `@unconfirmed/effect-sui` `Signer`: `Signer.signTransaction`,
 * `Signer.signPersonalMessage`, `Tx.execute` and `Tx.run` all work with it. `sign(intentMessage)`
 * hashes the intent message with BLAKE2b-256, hands `0x`-hex to `signHash` (Privy's
 * `signRawHash`), and answers the serialized Ed25519 signature (`0x00 || signature || publicKey`);
 * a failure from `signHash` or anything other than a 64-byte hex signature fails with
 * `Signer.SigningError`.
 */
export const privySigner = (wallet: SuiWallet, signHash: SignHash): Signer.Signer => {
  const pk = wallet.publicKey.bytes.slice();
  const publicKey: SignatureScheme.PublicKey = { flag: Ed25519.FLAG, bytes: pk };
  return {
    address: wallet.address,
    publicKey,
    sign: (intentMessage) =>
      Effect.gen(function* () {
        const digest = Hash.blake2b256(intentMessage);
        const raw = yield* Effect.tryPromise({
          try: () => signHash(`0x${Bytes.toHex(digest)}`),
          catch: (cause) =>
            new Signer.SigningError({
              reason: 'failed',
              message: cause instanceof Error ? cause.message : String(cause),
            }),
        });
        const hex = raw.replace(/^0x/i, '');
        if (!/^[0-9a-f]{128}$/i.test(hex)) {
          return yield* new Signer.SigningError({
            reason: 'failed',
            message: `Privy answered no Ed25519 signature (${hex.length % 2 === 0 && /^[0-9a-f]*$/i.test(hex) ? `${hex.length / 2} bytes` : 'invalid hex'})`,
          });
        }
        const sig = Bytes.fromHex(hex);
        const out = new Uint8Array(1 + ED25519_SIGNATURE_BYTES + ED25519_PUBLIC_KEY_BYTES);
        out[0] = Ed25519.FLAG;
        out.set(sig, 1);
        out.set(pk, 1 + ED25519_SIGNATURE_BYTES);
        return out;
      }),
  };
};
