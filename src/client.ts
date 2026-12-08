/**
 * `@unconfirmed/privy-auth/client`: pure-Effect, zero-React browser client over `@privy-io/js-sdk-core`.
 * Manages Privy initialization, email/OAuth/passkey sign-in, session restoration, Sui & EVM embedded
 * wallet creation, raw Ed25519 hash signing (Sui), EIP-191 personal_sign & EIP-712 eth_signTypedData_v4
 * signing (EVM) via the hidden embedded-wallet iframe, and session signers.
 */
import Privy, { create, getWallet, LocalStorage, rawSign, updateWallet } from '@privy-io/js-sdk-core';
import { Context, Duration, Effect, Exit, Layer, Option, Ref, Schema, Semaphore } from 'effect';

import { evmWalletAccount, suiWalletAccount } from './account.js';
import { normalizeEvmAddress, normalizeSuiAddress } from './address.js';
import { type Eip712TypedData, normalizeEip712TypedData } from './eip712.js';
import { isSignedOutRefresh, PrivyCallFailed, type PrivyFailure, privyFailure, type PrivyStep } from './failure.js';
import { type OAuthProvider, PRIVY_OAUTH_PARAMS } from './oauth.js';

export { PrivyCallFailed };

/** A wallet linked to a Privy user, normalized to camelCase (compatible with `suiWalletAccount`, `evmWalletAccount`, and `suiWallet`). */
export interface PrivyLinkedWallet {
  readonly type: 'wallet';
  readonly id?: string | undefined;
  readonly address: string;
  readonly chainType: string;
  readonly walletClientType?: string | undefined;
  readonly publicKey?: string | undefined;
  readonly delegated?: boolean | undefined;
  readonly recoveryMethod?: string | undefined;
  readonly walletIndex?: number | undefined;
  readonly imported?: boolean | undefined;
}

/** An email account linked to a Privy user. */
export interface PrivyLinkedEmail {
  readonly type: 'email';
  readonly address: string;
}

/** A Google OAuth account linked to a Privy user. */
export interface PrivyLinkedGoogle {
  readonly type: 'google_oauth';
  readonly email: string;
  readonly subject: string;
  readonly name: string | null;
}

/** An Apple OAuth account linked to a Privy user. */
export interface PrivyLinkedApple {
  readonly type: 'apple_oauth';
  readonly email: string | null;
  readonly subject: string;
}

/** A Twitter/X OAuth account linked to a Privy user. */
export interface PrivyLinkedTwitter {
  readonly type: 'twitter_oauth';
  readonly username: string | null;
  readonly name: string | null;
  readonly subject: string;
}

/** A Discord OAuth account linked to a Privy user. */
export interface PrivyLinkedDiscord {
  readonly type: 'discord_oauth';
  readonly email: string | null;
  readonly username: string | null;
  readonly subject: string;
}

/** A passkey linked to a Privy user. */
export interface PrivyLinkedPasskey {
  readonly type: 'passkey';
  readonly credentialId?: string | undefined;
}

/** Any linked account on a `PrivyUser`. */
export type PrivyLinkedAccount =
  | PrivyLinkedWallet
  | PrivyLinkedEmail
  | PrivyLinkedGoogle
  | PrivyLinkedApple
  | PrivyLinkedTwitter
  | PrivyLinkedDiscord
  | PrivyLinkedPasskey
  | { readonly type: string; readonly [key: string]: unknown };

/** A Privy user as returned by `@unconfirmed/privy-auth/client` (compatible with `emailOf`, `suiWalletAccount`, `evmWalletAccount`, and `suiWallet`). */
export interface PrivyUser {
  readonly id: string;
  readonly linkedAccounts: ReadonlyArray<PrivyLinkedAccount>;
  readonly email?: { readonly address: string };
  readonly google?: { readonly email: string; readonly subject: string; readonly name: string | null };
  readonly apple?: { readonly email: string | null; readonly subject: string };
  readonly twitter?: { readonly username: string | null; readonly name: string | null; readonly subject: string };
  readonly discord?: { readonly email: string | null; readonly username: string | null; readonly subject: string };
}

/** A session signer to grant access to an embedded wallet. */
export interface SessionSignerSpec {
  readonly signerId: string;
  readonly policyIds?: ReadonlyArray<string> | undefined;
}

/** Input to `PrivyBrowserClient.addSigners`. */
export interface AddSignersInput {
  readonly address: string;
  readonly signers: ReadonlyArray<SessionSignerSpec>;
}

/** Input to `PrivyBrowserClient.removeSigners`. */
export interface RemoveSignersInput {
  readonly address: string;
}

/** Minimal raw user shape returned by `@privy-io/js-sdk-core`. */
export interface RawPrivyUser {
  readonly id: string;
  readonly linked_accounts: ReadonlyArray<unknown>;
}

/** Minimal EIP-1193 provider returned by `@privy-io/js-sdk-core`'s `embeddedWallet.getProvider`. */
export interface PrivyEvmProvider {
  request(args: { readonly method: string; readonly params?: ReadonlyArray<unknown> }): Promise<unknown>;
}

/** Minimal passkey auth surface on `@privy-io/js-sdk-core`. */
export interface PrivyPasskeyAuth {
  generateAuthenticationOptions(relyingParty?: string): Promise<{
    readonly options: {
      readonly challenge: string;
      readonly rp_id?: string | undefined;
      readonly timeout?: number | undefined;
      readonly user_verification?: string | undefined;
      readonly allow_credentials?: ReadonlyArray<{
        readonly type: string;
        readonly id: string;
        readonly transports?: ReadonlyArray<string> | undefined;
      }> | undefined;
    };
  }>;
  loginWithPasskey(input: unknown, challenge: string, relyingParty?: string): Promise<{ readonly user: RawPrivyUser }>;
  generateSignupOptions(relyingParty?: string): Promise<{
    readonly options: {
      readonly challenge: string;
      readonly rp: { readonly name: string; readonly id?: string | undefined };
      readonly user: { readonly id: string; readonly name: string; readonly display_name: string };
      readonly pub_key_cred_params: ReadonlyArray<{ readonly type: string; readonly alg: number }>;
      readonly timeout?: number | undefined;
      readonly attestation?: string | undefined;
      readonly authenticator_selection?: {
        readonly authenticator_attachment?: string | undefined;
        readonly require_resident_key?: boolean | undefined;
        readonly resident_key?: string | undefined;
        readonly user_verification?: string | undefined;
      } | undefined;
      readonly exclude_credentials?: ReadonlyArray<{
        readonly type: string;
        readonly id: string;
        readonly transports?: ReadonlyArray<string> | undefined;
      }> | undefined;
    };
  }>;
  signupWithPasskey(input: unknown, relyingParty?: string): Promise<{ readonly user: RawPrivyUser }>;
}

/** Minimal subset of `@privy-io/js-sdk-core`'s `Privy` instance used by `makePrivyClient`. */
export interface PrivySdk {
  initialize(): Promise<void>;
  setMessagePoster(poster: {
    postMessage(message: unknown, targetOrigin: string, transfer?: Transferable): void;
    reload(): void;
  }): void;
  getAccessToken(): Promise<string | null>;
  getIdentityToken(): Promise<string | null>;
  readonly auth: {
    readonly email: {
      sendCode(email: string): Promise<unknown>;
      loginWithCode(email: string, code: string): Promise<{ readonly user: RawPrivyUser }>;
    };
    readonly oauth: {
      generateURL(provider: OAuthProvider, redirectURI: string): Promise<{ readonly url: string }>;
      loginWithCode(authorizationCode: string, returnedStateCode: string, provider?: OAuthProvider): Promise<{ readonly user: RawPrivyUser }>;
    };
    readonly passkey?: PrivyPasskeyAuth | undefined;
    logout(opts?: { readonly userId?: string }): Promise<void>;
  };
  readonly user: {
    get(): Promise<{ readonly user: RawPrivyUser }>;
    refreshUser(): Promise<{ readonly user: RawPrivyUser }>;
  };
  readonly embeddedWallet: {
    getURL(): string;
    getURLAsync?(): Promise<string>;
    onMessage(event: unknown): void;
    signWithUserSigner(opts: { readonly message: string }): Promise<{ readonly signature: string }>;
    getProvider?(wallet: unknown): Promise<PrivyEvmProvider>;
  };
}

/** Wallet API helpers from `@privy-io/js-sdk-core` (injectable for tests). */
export interface PrivyWalletApi {
  readonly create: (sdk: PrivySdk, input: { readonly request: { readonly chain_type: 'sui' | 'ethereum' } }) => Promise<unknown>;
  readonly rawSign: (
    sdk: PrivySdk,
    sign: (opts: { readonly message: string }) => Promise<{ readonly signature: string }>,
    input: { readonly wallet_id: string; readonly params: { readonly hash: `0x${string}` } },
  ) => Promise<{ readonly data?: { readonly encoding?: string; readonly signature?: string } | undefined }>;
  readonly getWallet: (sdk: PrivySdk, input: { readonly wallet_id: string }) => Promise<{
    readonly additional_signers?: ReadonlyArray<{ readonly signer_id: string; readonly override_policy_ids?: ReadonlyArray<string> }>;
  }>;
  readonly updateWallet: (
    sdk: PrivySdk,
    target: { readonly wallet_id: string },
    sign: (opts: { readonly message: string }) => Promise<{ readonly signature: string }>,
    input: { readonly additional_signers: Array<{ readonly signer_id: string; readonly override_policy_ids: Array<string> }> },
  ) => Promise<unknown>;
}

/** Options for `makePrivyClient` and `PrivyBrowserClient.layer`. */
export interface PrivyClientOptions {
  readonly appId: string;
  readonly clientId?: string | undefined;
  /** Optional `@privy-io/js-sdk-core` instance override (for tests or custom storage). */
  readonly sdk?: PrivySdk | undefined;
  /** Optional Wallet API override (for tests). */
  readonly walletApi?: PrivyWalletApi | undefined;
  /**
   * Whether to wait for the hidden embedded-wallet iframe's `load` event before sending signer
   * messages. Defaults to `true` when using the real SDK and `false` when injecting a mock `sdk`.
   */
  readonly waitForIframeLoad?: boolean | undefined;
}

/** Operations exposed by `PrivyBrowserClient`. */
export interface PrivyBrowserClientShape {
  /**
   * Restores an existing Privy session on boot, or completes a pending OAuth callback if
   * `privy_oauth_code` and `privy_oauth_state` are present in `window.location.search` (cleaning
   * Privy's OAuth query parameters from the URL afterward). Returns `None` when signed out.
   */
  readonly restore: Effect.Effect<Option.Option<PrivyUser>, PrivyCallFailed>;
  /** Sends a one-time login code to `email`. */
  readonly sendCode: (email: string) => Effect.Effect<void, PrivyFailure>;
  /** Completes email sign-in with `email` and `code`. */
  readonly loginWithCode: (email: string, code: string) => Effect.Effect<PrivyUser, PrivyFailure>;
  /** Generates the OAuth authorization URL for `provider` and navigates the browser to it. */
  readonly initOAuth: (provider: OAuthProvider, redirectUri?: string) => Effect.Effect<void, PrivyFailure>;
  /** Authenticates (or signs up) using a browser WebAuthn passkey via Privy. */
  readonly loginWithPasskey: (mode?: 'login' | 'signup') => Effect.Effect<PrivyUser, PrivyFailure>;
  /**
   * Ensures the signed-in user has a Privy embedded Sui wallet (idempotent: returns the current
   * user if a Sui wallet already exists, otherwise creates one and refreshes the user).
   */
  readonly createSuiWallet: () => Effect.Effect<PrivyUser, PrivyCallFailed>;
  /**
   * Ensures the signed-in user has a Privy embedded EVM wallet (idempotent: returns the current
   * user if an Ethereum wallet already exists, otherwise creates one and refreshes the user).
   */
  readonly createEvmWallet: () => Effect.Effect<PrivyUser, PrivyCallFailed>;
  /** Returns the current Privy user (from cache or `sdk.user.get`), or `None` when signed out. */
  readonly getUser: () => Effect.Effect<Option.Option<PrivyUser>, PrivyCallFailed>;
  /** Returns the current Privy identity token, or `None` when absent. */
  readonly getIdentityToken: () => Effect.Effect<Option.Option<string>, PrivyCallFailed>;
  /** Returns the current Privy access token (refreshing if expired), or `None` when signed out. */
  readonly getAccessToken: () => Effect.Effect<Option.Option<string>, PrivyCallFailed>;
  /** Signs a 32-byte `hash` (`0x…`) with the user's embedded Sui wallet at `address`. */
  readonly signRawHash: (address: string, hash: `0x${string}`) => Effect.Effect<`0x${string}`, PrivyCallFailed>;
  /** Signs a personal message (`personal_sign`) with the user's embedded EVM wallet at `address`. */
  readonly signEvmMessage: (address: string, message: string) => Effect.Effect<`0x${string}`, PrivyCallFailed>;
  /**
   * Signs EIP-712 typed data (`eth_signTypedData_v4`) with the user's embedded EVM wallet at
   * `address`. Automatically normalizes `EIP712Domain` fields and `bigint` values.
   */
  readonly signEvmTypedData: (address: string, typedData: Eip712TypedData) => Effect.Effect<`0x${string}`, PrivyCallFailed>;
  /** Adds one or more session signers to the user's embedded wallet at `address`. */
  readonly addSigners: (input: AddSignersInput) => Effect.Effect<void, PrivyCallFailed>;
  /** Removes all session signers from the user's embedded wallet at `address`. */
  readonly removeSigners: (input: RemoveSignersInput) => Effect.Effect<void, PrivyCallFailed>;
  /** Logs the current user out, tears down the embedded-wallet iframe, and clears local session state. */
  readonly logout: () => Effect.Effect<void, PrivyCallFailed>;
}

const RawWalletAccount = Schema.Struct({
  type: Schema.Literal('wallet'),
  id: Schema.optional(Schema.NullOr(Schema.String)),
  address: Schema.String,
  chain_type: Schema.String,
  wallet_client_type: Schema.optional(Schema.NullOr(Schema.String)),
  wallet_client: Schema.optional(Schema.NullOr(Schema.String)),
  public_key: Schema.optional(Schema.NullOr(Schema.String)),
  delegated: Schema.optional(Schema.NullOr(Schema.Boolean)),
  recovery_method: Schema.optional(Schema.NullOr(Schema.String)),
  wallet_index: Schema.optional(Schema.NullOr(Schema.Number)),
  imported: Schema.optional(Schema.NullOr(Schema.Boolean)),
});

const RawEmailAccount = Schema.Struct({
  type: Schema.Literal('email'),
  address: Schema.String,
});

const RawGoogleAccount = Schema.Struct({
  type: Schema.Literal('google_oauth'),
  email: Schema.String,
  subject: Schema.String,
  name: Schema.optional(Schema.NullOr(Schema.String)),
});

const RawAppleAccount = Schema.Struct({
  type: Schema.Literal('apple_oauth'),
  email: Schema.optional(Schema.NullOr(Schema.String)),
  subject: Schema.String,
});

const RawTwitterAccount = Schema.Struct({
  type: Schema.Literal('twitter_oauth'),
  username: Schema.optional(Schema.NullOr(Schema.String)),
  name: Schema.optional(Schema.NullOr(Schema.String)),
  subject: Schema.String,
});

const RawDiscordAccount = Schema.Struct({
  type: Schema.Literal('discord_oauth'),
  email: Schema.optional(Schema.NullOr(Schema.String)),
  username: Schema.optional(Schema.NullOr(Schema.String)),
  subject: Schema.String,
});

const RawPasskeyAccount = Schema.Struct({
  type: Schema.Literal('passkey'),
  credential_id: Schema.optional(Schema.NullOr(Schema.String)),
});

const RawOtherAccount = Schema.Struct({
  type: Schema.String,
});

const decodeWallet = Schema.decodeUnknownOption(RawWalletAccount);
const decodeEmail = Schema.decodeUnknownOption(RawEmailAccount);
const decodeGoogle = Schema.decodeUnknownOption(RawGoogleAccount);
const decodeApple = Schema.decodeUnknownOption(RawAppleAccount);
const decodeTwitter = Schema.decodeUnknownOption(RawTwitterAccount);
const decodeDiscord = Schema.decodeUnknownOption(RawDiscordAccount);
const decodePasskey = Schema.decodeUnknownOption(RawPasskeyAccount);
const decodeOther = Schema.decodeUnknownOption(RawOtherAccount);

const decodeOAuthProvider = Schema.decodeUnknownOption(Schema.Literals(['google', 'apple', 'twitter', 'discord']));
const decodeIframeEvent = Schema.decodeUnknownOption(Schema.Struct({ event: Schema.String.check(Schema.isStartingWith('privy:')) }));
const decodeB64Url = Schema.decodeSync(Schema.Uint8ArrayFromBase64Url);
const encodeB64Url = Schema.encodeSync(Schema.Uint8ArrayFromBase64Url);

const EVM_SIGNATURE_RE = /^0x[0-9a-fA-F]{130}$/;
const IFRAME_LOAD_TIMEOUT = Duration.seconds(15);

/** Converts a raw `@privy-io/js-sdk-core` `User` (snake_case) to a `PrivyUser` (camelCase). */
export const toPrivyUser = (raw: RawPrivyUser): PrivyUser => {
  const linkedAccounts: PrivyLinkedAccount[] = [];
  let email: PrivyUser['email'];
  let google: PrivyUser['google'];
  let apple: PrivyUser['apple'];
  let twitter: PrivyUser['twitter'];
  let discord: PrivyUser['discord'];

  for (const item of raw.linked_accounts) {
    const wallet = decodeWallet(item);
    if (Option.isSome(wallet)) {
      const w = wallet.value;
      const clientType = w.wallet_client_type ?? w.wallet_client ?? undefined;
      linkedAccounts.push({
        type: 'wallet',
        ...(w.id != null ? { id: w.id } : {}),
        address: w.address,
        chainType: w.chain_type,
        ...(clientType !== undefined ? { walletClientType: clientType } : {}),
        ...(w.public_key != null ? { publicKey: w.public_key } : {}),
        ...(w.delegated != null ? { delegated: w.delegated } : {}),
        ...(w.recovery_method != null ? { recoveryMethod: w.recovery_method } : {}),
        ...(w.wallet_index != null ? { walletIndex: w.wallet_index } : {}),
        ...(w.imported != null ? { imported: w.imported } : {}),
      });
      continue;
    }

    const emailAccount = decodeEmail(item);
    if (Option.isSome(emailAccount)) {
      const e: PrivyLinkedEmail = { type: 'email', address: emailAccount.value.address };
      linkedAccounts.push(e);
      if (!email) email = { address: e.address };
      continue;
    }

    const googleAccount = decodeGoogle(item);
    if (Option.isSome(googleAccount)) {
      const g: PrivyLinkedGoogle = {
        type: 'google_oauth',
        email: googleAccount.value.email,
        subject: googleAccount.value.subject,
        name: googleAccount.value.name ?? null,
      };
      linkedAccounts.push(g);
      if (!google) google = { email: g.email, subject: g.subject, name: g.name };
      continue;
    }

    const appleAccount = decodeApple(item);
    if (Option.isSome(appleAccount)) {
      const a: PrivyLinkedApple = {
        type: 'apple_oauth',
        email: appleAccount.value.email ?? null,
        subject: appleAccount.value.subject,
      };
      linkedAccounts.push(a);
      if (!apple) apple = { email: a.email, subject: a.subject };
      continue;
    }

    const twitterAccount = decodeTwitter(item);
    if (Option.isSome(twitterAccount)) {
      const t: PrivyLinkedTwitter = {
        type: 'twitter_oauth',
        username: twitterAccount.value.username ?? null,
        name: twitterAccount.value.name ?? null,
        subject: twitterAccount.value.subject,
      };
      linkedAccounts.push(t);
      if (!twitter) twitter = { username: t.username, name: t.name, subject: t.subject };
      continue;
    }

    const discordAccount = decodeDiscord(item);
    if (Option.isSome(discordAccount)) {
      const d: PrivyLinkedDiscord = {
        type: 'discord_oauth',
        email: discordAccount.value.email ?? null,
        username: discordAccount.value.username ?? null,
        subject: discordAccount.value.subject,
      };
      linkedAccounts.push(d);
      if (!discord) discord = { email: d.email, username: d.username, subject: d.subject };
      continue;
    }

    const passkeyAccount = decodePasskey(item);
    if (Option.isSome(passkeyAccount)) {
      linkedAccounts.push({
        type: 'passkey',
        ...(passkeyAccount.value.credential_id != null ? { credentialId: passkeyAccount.value.credential_id } : {}),
      });
      continue;
    }

    if (Option.isSome(decodeOther(item))) {
      linkedAccounts.push(item as { readonly type: string; readonly [key: string]: unknown });
    }
  }

  return {
    id: raw.id,
    linkedAccounts,
    ...(email ? { email } : {}),
    ...(google ? { google } : {}),
    ...(apple ? { apple } : {}),
    ...(twitter ? { twitter } : {}),
    ...(discord ? { discord } : {}),
  };
};

const defaultWalletApi = { create, rawSign, getWallet, updateWallet } as unknown as PrivyWalletApi;

const stripOAuthParams = (href: string): string => {
  const url = new URL(href);
  for (const param of PRIVY_OAUTH_PARAMS) url.searchParams.delete(param);
  return url.toString();
};

const addressesMatch = (a: string, b: string): boolean => {
  const al = a.trim().toLowerCase();
  const bl = b.trim().toLowerCase();
  if (al === bl) return true;
  if (/^(0x)?[0-9a-f]{40}$/.test(al) && /^(0x)?[0-9a-f]{40}$/.test(bl)) {
    return normalizeEvmAddress(al) === normalizeEvmAddress(bl);
  }
  return normalizeSuiAddress(al) === normalizeSuiAddress(bl);
};

const findWalletId = (user: PrivyUser, address: string): Option.Option<string> => {
  for (const account of user.linkedAccounts) {
    if (account.type === 'wallet' && typeof account.id === 'string' && typeof account.address === 'string' && addressesMatch(account.address, address)) {
      return Option.some(account.id);
    }
  }
  return Option.none();
};

const findRawEmbeddedWallet = (rawUser: RawPrivyUser, chainType: 'ethereum' | 'sui', address?: string): Option.Option<Record<string, unknown>> => {
  for (const item of rawUser.linked_accounts) {
    const decoded = decodeWallet(item);
    if (Option.isNone(decoded)) continue;
    const w = decoded.value;
    if (w.chain_type !== chainType) continue;
    const clientType = w.wallet_client_type ?? w.wallet_client;
    if (clientType != null && !clientType.startsWith('privy')) continue;
    if (address !== undefined && !addressesMatch(w.address, address)) continue;
    return Option.some(item as Record<string, unknown>);
  }
  return Option.none();
};

const parseIframePayload = (data: unknown): unknown => {
  if (typeof data !== 'string') return data;
  try {
    return JSON.parse(data) as unknown;
  } catch {
    return undefined;
  }
};

interface MountedIframe {
  readonly ready: Promise<void> | null;
  readonly teardown: () => void;
}

const mountEmbeddedWalletIframe = (sdk: PrivySdk, url: string, waitForLoad: boolean): MountedIframe => {
  const origin = new URL(url).origin;
  const iframe = document.createElement('iframe');
  iframe.setAttribute('data-privy-embedded-wallet', '');
  iframe.setAttribute('aria-hidden', 'true');
  iframe.tabIndex = -1;
  iframe.width = '0';
  iframe.height = '0';
  iframe.style.display = 'none';
  iframe.style.width = '0px';
  iframe.style.height = '0px';

  const ready = waitForLoad
    ? new Promise<void>((resolve, reject) => {
        iframe.addEventListener('load', () => resolve(), { once: true });
        iframe.addEventListener('error', () => reject(new Error('Privy embedded wallet iframe failed to load.')), { once: true });
      })
    : null;

  const onMessage = (event: MessageEvent) => {
    if (event.origin !== origin) return;
    if (event.source !== null && iframe.contentWindow !== null && event.source !== iframe.contentWindow) return;
    const payload = parseIframePayload(event.data);
    if (Option.isSome(decodeIframeEvent(payload))) sdk.embeddedWallet.onMessage(payload);
  };

  window.addEventListener('message', onMessage);
  sdk.setMessagePoster({
    postMessage: (message, targetOrigin, transfer) => {
      const target = targetOrigin === '*' ? origin : targetOrigin;
      iframe.contentWindow?.postMessage(message, target, transfer ? [transfer] : undefined);
    },
    reload: () => {
      iframe.src = url;
    },
  });
  iframe.src = url;
  document.body.appendChild(iframe);

  return {
    ready,
    teardown: () => {
      window.removeEventListener('message', onMessage);
      iframe.remove();
    },
  };
};

const toBufferSource = (b64url: string): Uint8Array<ArrayBuffer> => new Uint8Array(decodeB64Url(b64url));
const fromBufferSource = (buf: ArrayBuffer | Uint8Array): string => encodeB64Url(buf instanceof Uint8Array ? buf : new Uint8Array(buf));

/**
 * Creates a `PrivyBrowserClient` service value backed by `@privy-io/js-sdk-core` (with no React
 * dependency). Initializes the SDK lazily on first use and mounts the hidden embedded-wallet
 * iframe lazily when a user-signer or EVM signing operation runs.
 */
export const makePrivyClient = (options: PrivyClientOptions): Effect.Effect<PrivyBrowserClientShape> =>
  Effect.gen(function* () {
    const sdk: PrivySdk =
      options.sdk ??
      (new Privy({
        appId: options.appId,
        ...(options.clientId !== undefined ? { clientId: options.clientId } : {}),
        storage: new LocalStorage(),
      }) as unknown as PrivySdk);
    const walletApi = options.walletApi ?? defaultWalletApi;
    const waitForIframeLoad = options.waitForIframeLoad ?? options.sdk === undefined;

    const currentUser = yield* Ref.make(Option.none<PrivyUser>());
    const currentRawUser = yield* Ref.make(Option.none<RawPrivyUser>());
    const createWalletLock = yield* Semaphore.make(1);
    let mountedIframe: MountedIframe | null = null;

    const [initOnce] = yield* Effect.cachedInvalidateWithTTL(
      Effect.tryPromise({
        try: () => sdk.initialize(),
        catch: (cause) => cause,
      }),
      (exit) => (Exit.isSuccess(exit) ? 'Infinity' : 0),
    );

    const ensureInit = <E>(onError: (cause: unknown) => E): Effect.Effect<void, E> => initOnce.pipe(Effect.mapError(onError));

    const callFailed = (call: PrivyCallFailed['call']) => (cause: unknown) => new PrivyCallFailed({ call, cause });
    const stepFailed = (step: PrivyStep) => (cause: unknown) => privyFailure(cause, step);

    const teardownIframe = Effect.sync(() => {
      mountedIframe?.teardown();
      mountedIframe = null;
    });

    const ensureIframe = (call: PrivyCallFailed['call']): Effect.Effect<void, PrivyCallFailed> =>
      Effect.gen(function* () {
        if (!mountedIframe) {
          const url = yield* Effect.tryPromise({
            try: async () => (sdk.embeddedWallet.getURLAsync ? await sdk.embeddedWallet.getURLAsync() : sdk.embeddedWallet.getURL()),
            catch: callFailed(call),
          });
          mountedIframe = mountEmbeddedWalletIframe(sdk, url, waitForIframeLoad);
        }
        if (mountedIframe.ready !== null) {
          const ready = mountedIframe.ready;
          yield* Effect.tryPromise({
            try: () => ready,
            catch: callFailed(call),
          }).pipe(
            Effect.timeoutOrElse({
              duration: IFRAME_LOAD_TIMEOUT,
              orElse: () => Effect.fail(callFailed(call)(new Error('Privy embedded wallet iframe timed out'))),
            }),
            Effect.tapError(() => teardownIframe),
          );
        }
      });

    const rememberRawUser = (raw: RawPrivyUser): Effect.Effect<PrivyUser> =>
      Effect.gen(function* () {
        const user = toPrivyUser(raw);
        yield* Ref.set(currentRawUser, Option.some(raw));
        yield* Ref.set(currentUser, Option.some(user));
        return user;
      });

    const fetchCurrentUser = (call: PrivyCallFailed['call']): Effect.Effect<PrivyUser, PrivyCallFailed> =>
      Effect.tryPromise({
        try: () => sdk.user.get(),
        catch: callFailed(call),
      }).pipe(Effect.flatMap(({ user }) => rememberRawUser(user)));

    const refreshCurrentUser = (call: PrivyCallFailed['call']): Effect.Effect<PrivyUser, PrivyCallFailed> =>
      Effect.tryPromise({
        try: () => sdk.user.refreshUser(),
        catch: callFailed(call),
      }).pipe(Effect.flatMap(({ user }) => rememberRawUser(user)));

    const resolveWalletId = (address: string, call: PrivyCallFailed['call']): Effect.Effect<string, PrivyCallFailed> =>
      Effect.gen(function* () {
        const cached = yield* Ref.get(currentUser);
        if (Option.isSome(cached)) {
          const found = findWalletId(cached.value, address);
          if (Option.isSome(found)) return found.value;
        }
        const refreshed = yield* fetchCurrentUser(call);
        const found = findWalletId(refreshed, address);
        if (Option.isNone(found)) return yield* new PrivyCallFailed({ call, cause: new Error('Wallet not found') });
        return found.value;
      });

    const resolveRawEvmAccount = (address: string, call: PrivyCallFailed['call']): Effect.Effect<Record<string, unknown>, PrivyCallFailed> =>
      Effect.gen(function* () {
        const cached = yield* Ref.get(currentRawUser);
        if (Option.isSome(cached)) {
          const found = findRawEmbeddedWallet(cached.value, 'ethereum', address);
          if (Option.isSome(found)) return found.value;
        }
        yield* fetchCurrentUser(call);
        const afterGet = yield* Ref.get(currentRawUser);
        if (Option.isSome(afterGet)) {
          const found = findRawEmbeddedWallet(afterGet.value, 'ethereum', address);
          if (Option.isSome(found)) return found.value;
        }
        yield* refreshCurrentUser(call);
        const afterRefresh = yield* Ref.get(currentRawUser);
        if (Option.isSome(afterRefresh)) {
          const found = findRawEmbeddedWallet(afterRefresh.value, 'ethereum', address);
          if (Option.isSome(found)) return found.value;
        }
        return yield* new PrivyCallFailed({ call, cause: new Error('Embedded EVM wallet not found') });
      });

    const signWithUserSigner = (opts: { readonly message: string }) => sdk.embeddedWallet.signWithUserSigner(opts);

    const restore: Effect.Effect<Option.Option<PrivyUser>, PrivyCallFailed> = Effect.gen(function* () {
      yield* ensureInit(callFailed('restore'));
      const url = new URL(window.location.href);
      const oauthCode = url.searchParams.get('privy_oauth_code');
      const oauthState = url.searchParams.get('privy_oauth_state');

      if (oauthCode !== null && oauthState !== null) {
        const rawProvider = url.searchParams.get('privy_oauth_provider');
        const provider = Option.getOrUndefined(decodeOAuthProvider(rawProvider));
        const cleaned = stripOAuthParams(window.location.href);
        window.history.replaceState(window.history.state, '', cleaned);
        const result = yield* Effect.tryPromise({
          try: () => sdk.auth.oauth.loginWithCode(oauthCode, oauthState, provider),
          catch: callFailed('restore'),
        });
        const user = yield* rememberRawUser(result.user);
        return Option.some(user);
      }

      const token = yield* Effect.tryPromise({
        try: () => sdk.getAccessToken(),
        catch: callFailed('restore'),
      });
      if (token === null) {
        yield* Ref.set(currentRawUser, Option.none());
        yield* Ref.set(currentUser, Option.none());
        return Option.none();
      }

      const userResult = yield* Effect.tryPromise({
        try: () => sdk.user.get(),
        catch: (cause) => cause,
      }).pipe(
        Effect.flatMap(({ user }) => rememberRawUser(user).pipe(Effect.map(Option.some))),
        Effect.catch((cause) =>
          isSignedOutRefresh(cause)
            ? Effect.andThen(Ref.set(currentRawUser, Option.none()), Ref.set(currentUser, Option.none())).pipe(Effect.as(Option.none<PrivyUser>()))
            : Effect.fail(callFailed('restore')(cause)),
        ),
      );
      return userResult;
    }).pipe(Effect.withSpan('PrivyBrowserClient.restore'));

    const sendCode = Effect.fn('PrivyBrowserClient.sendCode')(function* (email: string) {
      const onError = stepFailed('sendCode');
      yield* ensureInit(onError);
      yield* Effect.tryPromise({
        try: () => sdk.auth.email.sendCode(email),
        catch: onError,
      });
    });

    const loginWithCode = Effect.fn('PrivyBrowserClient.loginWithCode')(function* (email: string, code: string) {
      const onError = stepFailed('loginWithCode');
      yield* ensureInit(onError);
      const result = yield* Effect.tryPromise({
        try: () => sdk.auth.email.loginWithCode(email, code),
        catch: onError,
      });
      return yield* rememberRawUser(result.user);
    });

    const initOAuth = Effect.fn('PrivyBrowserClient.initOAuth')(function* (provider: OAuthProvider, redirectUri?: string) {
      const onError = stepFailed('login');
      yield* ensureInit(onError);
      const targetRedirect = redirectUri ?? stripOAuthParams(window.location.href);
      const { url } = yield* Effect.tryPromise({
        try: () => sdk.auth.oauth.generateURL(provider, targetRedirect),
        catch: onError,
      });
      yield* Effect.sync(() => {
        window.location.assign(url);
      });
    });

    const loginWithPasskey = Effect.fn('PrivyBrowserClient.loginWithPasskey')(function* (mode: 'login' | 'signup' = 'login') {
      const onError = stepFailed('login');
      const passkey = sdk.auth.passkey;
      if (!passkey || typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials) {
        return yield* onError(new Error('Passkeys are not supported in this browser.'));
      }
      yield* ensureInit(onError);
      const rp = window.location.hostname;

      if (mode === 'login') {
        const { options: opts } = yield* Effect.tryPromise({
          try: () => passkey.generateAuthenticationOptions(rp),
          catch: onError,
        });
        const cred = yield* Effect.tryPromise({
          try: async () => {
            const allowCredentials = (opts.allow_credentials ?? []).map((c) => ({
              type: c.type as PublicKeyCredentialType,
              id: toBufferSource(c.id),
              ...(c.transports ? { transports: c.transports as AuthenticatorTransport[] } : {}),
            }));
            const publicKey: PublicKeyCredentialRequestOptions = {
              challenge: toBufferSource(opts.challenge),
              ...(opts.rp_id ? { rpId: opts.rp_id } : {}),
              ...(opts.timeout ? { timeout: opts.timeout } : {}),
              ...(opts.user_verification ? { userVerification: opts.user_verification as UserVerificationRequirement } : {}),
              ...(allowCredentials.length ? { allowCredentials } : {}),
            };
            const got = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
            if (!got) throw Object.assign(new Error('Passkey prompt was cancelled.'), { code: 'oauth_user_denied' });
            const resp = got.response as AuthenticatorAssertionResponse;
            return {
              id: got.id,
              rawId: fromBufferSource(got.rawId),
              type: 'public-key' as const,
              response: {
                clientDataJSON: fromBufferSource(resp.clientDataJSON),
                authenticatorData: fromBufferSource(resp.authenticatorData),
                signature: fromBufferSource(resp.signature),
                ...(resp.userHandle ? { userHandle: fromBufferSource(resp.userHandle) } : {}),
              },
              clientExtensionResults: got.getClientExtensionResults(),
            };
          },
          catch: onError,
        });
        const res = yield* Effect.tryPromise({
          try: () => passkey.loginWithPasskey(cred, opts.challenge, rp),
          catch: onError,
        });
        return yield* rememberRawUser(res.user);
      }

      const { options: opts } = yield* Effect.tryPromise({
        try: () => passkey.generateSignupOptions(rp),
        catch: onError,
      });
      const cred = yield* Effect.tryPromise({
        try: async () => {
          const excludeCredentials = (opts.exclude_credentials ?? []).map((c) => ({
            type: c.type as PublicKeyCredentialType,
            id: toBufferSource(c.id),
            ...(c.transports ? { transports: c.transports as AuthenticatorTransport[] } : {}),
          }));
          const authSel = opts.authenticator_selection;
          const publicKey: PublicKeyCredentialCreationOptions = {
            challenge: toBufferSource(opts.challenge),
            rp: { name: opts.rp.name, ...(opts.rp.id ? { id: opts.rp.id } : {}) },
            user: {
              id: toBufferSource(opts.user.id),
              name: opts.user.name,
              displayName: opts.user.display_name,
            },
            pubKeyCredParams: opts.pub_key_cred_params.map((p) => ({
              type: p.type as PublicKeyCredentialType,
              alg: p.alg,
            })),
            ...(opts.timeout ? { timeout: opts.timeout } : {}),
            ...(opts.attestation ? { attestation: opts.attestation as AttestationConveyancePreference } : {}),
            ...(authSel
              ? {
                  authenticatorSelection: {
                    ...(authSel.authenticator_attachment ? { authenticatorAttachment: authSel.authenticator_attachment as AuthenticatorAttachment } : {}),
                    ...(authSel.require_resident_key !== undefined ? { requireResidentKey: authSel.require_resident_key } : {}),
                    ...(authSel.resident_key ? { residentKey: authSel.resident_key as ResidentKeyRequirement } : {}),
                    ...(authSel.user_verification ? { userVerification: authSel.user_verification as UserVerificationRequirement } : {}),
                  },
                }
              : {}),
            ...(excludeCredentials.length ? { excludeCredentials } : {}),
          };
          const got = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
          if (!got) throw Object.assign(new Error('Passkey creation was cancelled.'), { code: 'oauth_user_denied' });
          const resp = got.response as AuthenticatorAttestationResponse;
          return {
            id: got.id,
            rawId: fromBufferSource(got.rawId),
            type: 'public-key' as const,
            response: {
              clientDataJSON: fromBufferSource(resp.clientDataJSON),
              attestationObject: fromBufferSource(resp.attestationObject),
            },
            clientExtensionResults: got.getClientExtensionResults(),
          };
        },
        catch: onError,
      });
      const res = yield* Effect.tryPromise({
        try: () => passkey.signupWithPasskey(cred, rp),
        catch: onError,
      });
      return yield* rememberRawUser(res.user);
    });

    const createSuiWallet = Effect.fn('PrivyBrowserClient.createSuiWallet')(function* () {
      return yield* createWalletLock.withPermit(
        Effect.gen(function* () {
          yield* ensureInit(callFailed('createSuiWallet'));
          const cached = yield* Ref.get(currentUser);
          const user = Option.isSome(cached) ? cached.value : yield* fetchCurrentUser('createSuiWallet');
          if (Option.isSome(suiWalletAccount(user.linkedAccounts))) return user;
          yield* Effect.tryPromise({
            try: () => walletApi.create(sdk, { request: { chain_type: 'sui' } }),
            catch: callFailed('createSuiWallet'),
          });
          return yield* refreshCurrentUser('createSuiWallet');
        }),
      );
    });

    const createEvmWallet = Effect.fn('PrivyBrowserClient.createEvmWallet')(function* () {
      return yield* createWalletLock.withPermit(
        Effect.gen(function* () {
          yield* ensureInit(callFailed('createEvmWallet'));
          const cached = yield* Ref.get(currentUser);
          const user = Option.isSome(cached) ? cached.value : yield* fetchCurrentUser('createEvmWallet');
          if (Option.isSome(evmWalletAccount(user.linkedAccounts))) return user;
          yield* Effect.tryPromise({
            try: () => walletApi.create(sdk, { request: { chain_type: 'ethereum' } }),
            catch: callFailed('createEvmWallet'),
          });
          return yield* refreshCurrentUser('createEvmWallet');
        }),
      );
    });

    const getUser = Effect.fn('PrivyBrowserClient.getUser')(function* () {
      yield* ensureInit(callFailed('restore'));
      const cached = yield* Ref.get(currentUser);
      if (Option.isSome(cached)) return cached;
      return yield* Effect.tryPromise({
        try: () => sdk.user.get(),
        catch: (cause) => cause,
      }).pipe(
        Effect.flatMap(({ user }) => rememberRawUser(user).pipe(Effect.map(Option.some))),
        Effect.catch((cause) => (isSignedOutRefresh(cause) ? Effect.succeed(Option.none<PrivyUser>()) : Effect.fail(callFailed('restore')(cause)))),
      );
    });

    const getIdentityToken = Effect.fn('PrivyBrowserClient.getIdentityToken')(function* () {
      yield* ensureInit(callFailed('identityToken'));
      const token = yield* Effect.tryPromise({
        try: () => sdk.getIdentityToken(),
        catch: callFailed('identityToken'),
      });
      return Option.fromNullishOr(token);
    });

    const getAccessToken = Effect.fn('PrivyBrowserClient.getAccessToken')(function* () {
      yield* ensureInit(callFailed('accessToken'));
      const token = yield* Effect.tryPromise({
        try: () => sdk.getAccessToken(),
        catch: callFailed('accessToken'),
      });
      return Option.fromNullishOr(token);
    });

    const signRawHash = Effect.fn('PrivyBrowserClient.signRawHash')(function* (address: string, hash: `0x${string}`) {
      return yield* Effect.uninterruptible(
        Effect.gen(function* () {
          yield* ensureInit(callFailed('signRawHash'));
          yield* ensureIframe('signRawHash');
          const walletId = yield* resolveWalletId(address, 'signRawHash');
          const res = yield* Effect.tryPromise({
            try: () => walletApi.rawSign(sdk, signWithUserSigner, { wallet_id: walletId, params: { hash } }),
            catch: callFailed('signRawHash'),
          });
          if (res.data?.encoding === 'hex' && typeof res.data.signature === 'string') {
            return res.data.signature as `0x${string}`;
          }
          return yield* new PrivyCallFailed({ call: 'signRawHash', cause: new Error('Failed to sign') });
        }),
      );
    });

    const getEvmProvider = (address: string, call: 'signEvmMessage' | 'signEvmTypedData') =>
      Effect.gen(function* () {
        if (typeof sdk.embeddedWallet.getProvider !== 'function') {
          return yield* new PrivyCallFailed({ call, cause: new Error('Embedded EVM provider is unavailable on this SDK') });
        }
        const getProvider = sdk.embeddedWallet.getProvider.bind(sdk.embeddedWallet);
        const rawAccount = yield* resolveRawEvmAccount(address, call);
        const provider = yield* Effect.tryPromise({
          try: () => getProvider(rawAccount),
          catch: callFailed(call),
        });
        return { provider, accountAddress: String(rawAccount.address) };
      });

    const signEvmMessage = Effect.fn('PrivyBrowserClient.signEvmMessage')(function* (address: string, message: string) {
      return yield* Effect.uninterruptible(
        Effect.gen(function* () {
          yield* ensureInit(callFailed('signEvmMessage'));
          yield* ensureIframe('signEvmMessage');
          const { provider, accountAddress } = yield* getEvmProvider(address, 'signEvmMessage');
          const sig = yield* Effect.tryPromise({
            try: () => provider.request({ method: 'personal_sign', params: [message, accountAddress] }),
            catch: callFailed('signEvmMessage'),
          });
          if (typeof sig === 'string' && EVM_SIGNATURE_RE.test(sig)) {
            return sig as `0x${string}`;
          }
          return yield* new PrivyCallFailed({ call: 'signEvmMessage', cause: new Error('Invalid EVM signature') });
        }),
      );
    });

    const signEvmTypedData = Effect.fn('PrivyBrowserClient.signEvmTypedData')(function* (address: string, typedData: Eip712TypedData) {
      return yield* Effect.uninterruptible(
        Effect.gen(function* () {
          yield* ensureInit(callFailed('signEvmTypedData'));
          yield* ensureIframe('signEvmTypedData');
          const { provider, accountAddress } = yield* getEvmProvider(address, 'signEvmTypedData');
          const normalized = normalizeEip712TypedData(typedData);
          const sig = yield* Effect.tryPromise({
            try: () => provider.request({ method: 'eth_signTypedData_v4', params: [accountAddress, JSON.stringify(normalized)] }),
            catch: callFailed('signEvmTypedData'),
          });
          if (typeof sig === 'string' && EVM_SIGNATURE_RE.test(sig)) {
            return sig as `0x${string}`;
          }
          return yield* new PrivyCallFailed({ call: 'signEvmTypedData', cause: new Error('Invalid EVM signature') });
        }),
      );
    });

    const addSigners = Effect.fn('PrivyBrowserClient.addSigners')(function* (input: AddSignersInput) {
      yield* ensureInit(callFailed('addSigners'));
      if (input.signers.length === 0) {
        return yield* new PrivyCallFailed({ call: 'addSigners', cause: new Error('Must specify at least one signer to add') });
      }
      yield* ensureIframe('addSigners');
      const walletId = yield* resolveWalletId(input.address, 'addSigners');
      const wallet = yield* Effect.tryPromise({
        try: () => walletApi.getWallet(sdk, { wallet_id: walletId }),
        catch: callFailed('addSigners'),
      });
      const existing = (wallet.additional_signers ?? []).map((signer) => ({
        signer_id: signer.signer_id,
        override_policy_ids: [...(signer.override_policy_ids ?? [])],
      }));
      const added = input.signers.map((signer) => ({
        signer_id: signer.signerId,
        override_policy_ids: [...(signer.policyIds ?? [])],
      }));
      yield* Effect.tryPromise({
        try: () => walletApi.updateWallet(sdk, { wallet_id: walletId }, signWithUserSigner, { additional_signers: [...existing, ...added] }),
        catch: callFailed('addSigners'),
      });
      yield* refreshCurrentUser('addSigners');
    });

    const removeSigners = Effect.fn('PrivyBrowserClient.removeSigners')(function* (input: RemoveSignersInput) {
      yield* ensureInit(callFailed('removeSigners'));
      yield* ensureIframe('removeSigners');
      const walletId = yield* resolveWalletId(input.address, 'removeSigners');
      yield* Effect.tryPromise({
        try: () => walletApi.updateWallet(sdk, { wallet_id: walletId }, signWithUserSigner, { additional_signers: [] }),
        catch: callFailed('removeSigners'),
      });
      yield* refreshCurrentUser('removeSigners');
    });

    const logout = Effect.fn('PrivyBrowserClient.logout')(function* () {
      yield* ensureInit(callFailed('logout'));
      const cached = yield* Ref.get(currentUser);
      yield* Effect.tryPromise({
        try: () => sdk.auth.logout(Option.isSome(cached) ? { userId: cached.value.id } : undefined),
        catch: callFailed('logout'),
      });
      yield* teardownIframe;
      yield* Ref.set(currentRawUser, Option.none());
      yield* Ref.set(currentUser, Option.none());
    });

    return PrivyBrowserClient.of({
      restore,
      sendCode,
      loginWithCode,
      initOAuth,
      loginWithPasskey,
      createSuiWallet,
      createEvmWallet,
      getUser,
      getIdentityToken,
      getAccessToken,
      signRawHash,
      signEvmMessage,
      signEvmTypedData,
      addSigners,
      removeSigners,
      logout,
    });
  });

/** Pure-Effect Privy browser client service (`@unconfirmed/privy-auth/client`). */
export class PrivyBrowserClient extends Context.Service<PrivyBrowserClient, PrivyBrowserClientShape>()('@unconfirmed/privy-auth/client/PrivyBrowserClient') {
  /** Builds a `PrivyBrowserClient` layer for `options.appId`. */
  static readonly layer = (options: PrivyClientOptions): Layer.Layer<PrivyBrowserClient> => Layer.effect(PrivyBrowserClient, makePrivyClient(options));
}
