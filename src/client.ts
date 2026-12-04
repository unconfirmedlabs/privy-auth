/**
 * `@misofm/privy-auth/client`: pure-Effect, zero-React browser client over `@privy-io/js-sdk-core`.
 * Manages Privy initialization, email & OAuth sign-in, session restoration, Sui embedded wallet
 * creation, raw Ed25519 hash signing via the hidden embedded-wallet iframe, and session signers.
 */
import Privy, { create, getWallet, LocalStorage, rawSign, updateWallet } from '@privy-io/js-sdk-core';
import { Context, Effect, Exit, Layer, Option, Ref, Schema, Semaphore } from 'effect';

import { suiWalletAccount } from './account.js';
import { normalizeSuiAddress } from './address.js';
import { isSignedOutRefresh, PrivyCallFailed, type PrivyFailure, privyFailure, type PrivyStep } from './failure.js';
import { type OAuthProvider, PRIVY_OAUTH_PARAMS } from './oauth.js';

export { PrivyCallFailed };

/** A wallet linked to a Privy user, normalized to camelCase (compatible with `suiWalletAccount` and `suiWallet`). */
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

/** Any linked account on a `PrivyUser`. */
export type PrivyLinkedAccount =
  | PrivyLinkedWallet
  | PrivyLinkedEmail
  | PrivyLinkedGoogle
  | PrivyLinkedApple
  | { readonly type: string; readonly [key: string]: unknown };

/** A Privy user as returned by `@misofm/privy-auth/client` (compatible with `emailOf`, `suiWalletAccount`, and `suiWallet`). */
export interface PrivyUser {
  readonly id: string;
  readonly linkedAccounts: ReadonlyArray<PrivyLinkedAccount>;
  readonly email?: { readonly address: string };
  readonly google?: { readonly email: string; readonly subject: string; readonly name: string | null };
  readonly apple?: { readonly email: string | null; readonly subject: string };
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

/** Minimal subset of `@privy-io/js-sdk-core`'s `Privy` instance used by `makePrivyClient`. */
export interface PrivySdk {
  initialize(): Promise<void>;
  setMessagePoster(poster: { postMessage(message: unknown, targetOrigin: string): void; reload(): void }): void;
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
    logout(opts?: { readonly userId?: string }): Promise<void>;
  };
  readonly user: {
    get(): Promise<{ readonly user: RawPrivyUser }>;
    refreshUser(): Promise<{ readonly user: RawPrivyUser }>;
  };
  readonly embeddedWallet: {
    getURL(): string;
    onMessage(event: unknown): void;
    signWithUserSigner(opts: { readonly message: string }): Promise<{ readonly signature: string }>;
  };
}

/** Wallet API helpers from `@privy-io/js-sdk-core` (injectable for tests). */
export interface PrivyWalletApi {
  readonly create: (sdk: PrivySdk, input: { readonly request: { readonly chain_type: 'sui' } }) => Promise<unknown>;
  readonly rawSign: (
    sdk: PrivySdk,
    sign: (opts: { readonly message: string }) => Promise<{ readonly signature: string }>,
    input: { readonly wallet_id: string; readonly params: { readonly hash: `0x${string}` } },
  ) => Promise<{ readonly data?: { readonly encoding?: string; readonly signature?: string } | undefined }>;
  readonly getWallet: (sdk: PrivySdk, input: { readonly wallet_id: string }) => Promise<{ readonly additional_signers?: ReadonlyArray<{ readonly signer_id: string; readonly override_policy_ids?: ReadonlyArray<string> }> }>;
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
  /**
   * Ensures the signed-in user has a Privy embedded Sui wallet (idempotent: returns the current
   * user if a Sui wallet already exists, otherwise creates one and refreshes the user).
   */
  readonly createSuiWallet: () => Effect.Effect<PrivyUser, PrivyCallFailed>;
  /** Returns the current Privy identity token, or `None` when absent. */
  readonly getIdentityToken: () => Effect.Effect<Option.Option<string>, PrivyCallFailed>;
  /** Returns the current Privy access token (refreshing if expired), or `None` when signed out. */
  readonly getAccessToken: () => Effect.Effect<Option.Option<string>, PrivyCallFailed>;
  /** Signs a 32-byte `hash` (`0x…`) with the user's embedded Sui wallet at `address`. */
  readonly signRawHash: (address: string, hash: `0x${string}`) => Effect.Effect<`0x${string}`, PrivyCallFailed>;
  /** Adds one or more session signers to the user's embedded wallet at `address`. */
  readonly addSigners: (input: AddSignersInput) => Effect.Effect<void, PrivyCallFailed>;
  /** Removes all session signers from the user's embedded wallet at `address`. */
  readonly removeSigners: (input: RemoveSignersInput) => Effect.Effect<void, PrivyCallFailed>;
  /** Logs the current user out and clears local session state. */
  readonly logout: () => Effect.Effect<void, PrivyCallFailed>;
}

const RawWalletAccount = Schema.Struct({
  type: Schema.Literal('wallet'),
  id: Schema.optional(Schema.NullOr(Schema.String)),
  address: Schema.String,
  chain_type: Schema.String,
  wallet_client_type: Schema.optional(Schema.NullOr(Schema.String)),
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

const RawOtherAccount = Schema.Struct({
  type: Schema.String,
});

const decodeWallet = Schema.decodeUnknownOption(RawWalletAccount);
const decodeEmail = Schema.decodeUnknownOption(RawEmailAccount);
const decodeGoogle = Schema.decodeUnknownOption(RawGoogleAccount);
const decodeApple = Schema.decodeUnknownOption(RawAppleAccount);
const decodeOther = Schema.decodeUnknownOption(RawOtherAccount);

const decodeOAuthProvider = Schema.decodeUnknownOption(Schema.Literals(['google', 'apple']));
const decodeIframeEvent = Schema.decodeUnknownOption(Schema.Struct({ event: Schema.String.check(Schema.isStartingWith('privy:')) }));

/** Converts a raw `@privy-io/js-sdk-core` `User` (snake_case) to a `PrivyUser` (camelCase). */
export const toPrivyUser = (raw: RawPrivyUser): PrivyUser => {
  const linkedAccounts: PrivyLinkedAccount[] = [];
  let email: PrivyUser['email'];
  let google: PrivyUser['google'];
  let apple: PrivyUser['apple'];

  for (const item of raw.linked_accounts) {
    const wallet = decodeWallet(item);
    if (Option.isSome(wallet)) {
      const w = wallet.value;
      linkedAccounts.push({
        type: 'wallet',
        ...(w.id != null ? { id: w.id } : {}),
        address: w.address,
        chainType: w.chain_type,
        ...(w.wallet_client_type != null ? { walletClientType: w.wallet_client_type } : {}),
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
  };
};

const defaultWalletApi = { create, rawSign, getWallet, updateWallet } as unknown as PrivyWalletApi;

const stripOAuthParams = (href: string): string => {
  const url = new URL(href);
  for (const param of PRIVY_OAUTH_PARAMS) url.searchParams.delete(param);
  return url.toString();
};

const addressesMatch = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase() || normalizeSuiAddress(a) === normalizeSuiAddress(b);

const findWalletId = (user: PrivyUser, address: string): Option.Option<string> => {
  for (const account of user.linkedAccounts) {
    if (account.type === 'wallet' && typeof account.id === 'string' && typeof account.address === 'string' && addressesMatch(account.address, address)) {
      return Option.some(account.id);
    }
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

const mountEmbeddedWalletIframe = (sdk: PrivySdk): void => {
  const url = sdk.embeddedWallet.getURL();
  const origin = new URL(url).origin;
  const iframe = document.createElement('iframe');
  iframe.width = '0';
  iframe.height = '0';
  iframe.style.display = 'none';
  iframe.style.width = '0px';
  iframe.style.height = '0px';
  iframe.src = url;

  const onMessage = (event: MessageEvent) => {
    if (event.origin !== origin) return;
    const payload = parseIframePayload(event.data);
    if (Option.isSome(decodeIframeEvent(payload))) sdk.embeddedWallet.onMessage(payload);
  };

  window.addEventListener('message', onMessage);
  document.body.appendChild(iframe);
  sdk.setMessagePoster({
    postMessage: (message, targetOrigin) => {
      iframe.contentWindow?.postMessage(message, targetOrigin === '*' ? origin : targetOrigin);
    },
    reload: () => {
      iframe.src = url;
    },
  });
};

/**
 * Creates a `PrivyBrowserClient` service value backed by `@privy-io/js-sdk-core` (with no React
 * dependency). Initializes the SDK lazily on first use and mounts the hidden embedded-wallet
 * iframe lazily when a user-signer operation (`signRawHash`, `addSigners`, `removeSigners`) runs.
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

    const currentUser = yield* Ref.make(Option.none<PrivyUser>());
    const createWalletLock = yield* Semaphore.make(1);
    let iframeMounted = false;

    const [initOnce] = yield* Effect.cachedInvalidateWithTTL(
      Effect.tryPromise({
        try: () => sdk.initialize(),
        catch: (cause) => cause,
      }),
      (exit) => (Exit.isSuccess(exit) ? 'Infinity' : 0),
    );

    const ensureInit = <E>(onError: (cause: unknown) => E): Effect.Effect<void, E> => initOnce.pipe(Effect.mapError(onError));

    const ensureIframe = Effect.sync(() => {
      if (iframeMounted) return;
      mountEmbeddedWalletIframe(sdk);
      iframeMounted = true;
    });

    const callFailed = (call: PrivyCallFailed['call']) => (cause: unknown) => new PrivyCallFailed({ call, cause });
    const stepFailed = (step: PrivyStep) => (cause: unknown) => privyFailure(cause, step);

    const fetchCurrentUser = (call: PrivyCallFailed['call']): Effect.Effect<PrivyUser, PrivyCallFailed> =>
      Effect.tryPromise({
        try: () => sdk.user.get(),
        catch: callFailed(call),
      }).pipe(
        Effect.map(({ user }) => toPrivyUser(user)),
        Effect.tap((user) => Ref.set(currentUser, Option.some(user))),
      );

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
        const user = toPrivyUser(result.user);
        yield* Ref.set(currentUser, Option.some(user));
        return Option.some(user);
      }

      const token = yield* Effect.tryPromise({
        try: () => sdk.getAccessToken(),
        catch: callFailed('restore'),
      });
      if (token === null) {
        yield* Ref.set(currentUser, Option.none());
        return Option.none();
      }

      const userResult = yield* Effect.tryPromise({
        try: () => sdk.user.get(),
        catch: (cause) => cause,
      }).pipe(
        Effect.map(({ user }) => Option.some(toPrivyUser(user))),
        Effect.catch((cause) => (isSignedOutRefresh(cause) ? Effect.succeed(Option.none<PrivyUser>()) : Effect.fail(callFailed('restore')(cause)))),
      );
      yield* Ref.set(currentUser, userResult);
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
      const user = toPrivyUser(result.user);
      yield* Ref.set(currentUser, Option.some(user));
      return user;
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
          const refreshed = yield* Effect.tryPromise({
            try: () => sdk.user.refreshUser(),
            catch: callFailed('createSuiWallet'),
          });
          const updated = toPrivyUser(refreshed.user);
          yield* Ref.set(currentUser, Option.some(updated));
          return updated;
        }),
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
      yield* ensureInit(callFailed('signRawHash'));
      yield* ensureIframe;
      const walletId = yield* resolveWalletId(address, 'signRawHash');
      const res = yield* Effect.tryPromise({
        try: () => walletApi.rawSign(sdk, signWithUserSigner, { wallet_id: walletId, params: { hash } }),
        catch: callFailed('signRawHash'),
      });
      if (res.data?.encoding === 'hex' && typeof res.data.signature === 'string') {
        return res.data.signature as `0x${string}`;
      }
      return yield* new PrivyCallFailed({ call: 'signRawHash', cause: new Error('Failed to sign') });
    });

    const addSigners = Effect.fn('PrivyBrowserClient.addSigners')(function* (input: AddSignersInput) {
      yield* ensureInit(callFailed('addSigners'));
      if (input.signers.length === 0) {
        return yield* new PrivyCallFailed({ call: 'addSigners', cause: new Error('Must specify at least one signer to add') });
      }
      yield* ensureIframe;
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
      const refreshed = yield* Effect.tryPromise({
        try: () => sdk.user.refreshUser(),
        catch: callFailed('addSigners'),
      });
      yield* Ref.set(currentUser, Option.some(toPrivyUser(refreshed.user)));
    });

    const removeSigners = Effect.fn('PrivyBrowserClient.removeSigners')(function* (input: RemoveSignersInput) {
      yield* ensureInit(callFailed('removeSigners'));
      yield* ensureIframe;
      const walletId = yield* resolveWalletId(input.address, 'removeSigners');
      yield* Effect.tryPromise({
        try: () => walletApi.updateWallet(sdk, { wallet_id: walletId }, signWithUserSigner, { additional_signers: [] }),
        catch: callFailed('removeSigners'),
      });
      const refreshed = yield* Effect.tryPromise({
        try: () => sdk.user.refreshUser(),
        catch: callFailed('removeSigners'),
      });
      yield* Ref.set(currentUser, Option.some(toPrivyUser(refreshed.user)));
    });

    const logout = Effect.fn('PrivyBrowserClient.logout')(function* () {
      yield* ensureInit(callFailed('logout'));
      const cached = yield* Ref.get(currentUser);
      yield* Effect.tryPromise({
        try: () => sdk.auth.logout(Option.isSome(cached) ? { userId: cached.value.id } : undefined),
        catch: callFailed('logout'),
      });
      yield* Ref.set(currentUser, Option.none());
    });

    return PrivyBrowserClient.of({
      restore,
      sendCode,
      loginWithCode,
      initOAuth,
      createSuiWallet,
      getIdentityToken,
      getAccessToken,
      signRawHash,
      addSigners,
      removeSigners,
      logout,
    });
  });

/** Pure-Effect Privy browser client service (`@misofm/privy-auth/client`). */
export class PrivyBrowserClient extends Context.Service<PrivyBrowserClient, PrivyBrowserClientShape>()('@misofm/privy-auth/client/PrivyBrowserClient') {
  /** Builds a `PrivyBrowserClient` layer for `options.appId`. */
  static readonly layer = (options: PrivyClientOptions): Layer.Layer<PrivyBrowserClient> => Layer.effect(PrivyBrowserClient, makePrivyClient(options));
}
