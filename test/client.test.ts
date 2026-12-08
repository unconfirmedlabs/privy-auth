import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { Effect, Exit, Option } from 'effect';

import {
  makePrivyClient,
  PrivyBrowserClient,
  PrivyCallFailed,
  type PrivySdk,
  type PrivyWalletApi,
  type RawPrivyUser,
  toPrivyUser,
} from '../src/client.js';
import { emailOf, evmWalletAccount, normalizeEip712TypedData, suiWalletAccount } from '../src/index.js';

const SUI_ADDRESS = '0x00000000000000000000000000000000000000000000000000000000000000ab';
const SUI_SHORT = '0xab';
const SUI_PUBLIC_KEY = '0x' + '11'.repeat(32);
const WALLET_ID = 'wallet_sui_1';
const EVM_ADDRESS = '0xd16b2e0dd0aa7b2e2f4e3ab7ef9f311cc8be22d1';
const EVM_WALLET_ID = 'wallet_evm_1';
const EVM_SIGNATURE = `0x${'cc'.repeat(65)}` as const;

const rawUserWithoutWallet: RawPrivyUser = {
  id: 'did:privy:user-1',
  linked_accounts: [{ type: 'email', address: 'artist@miso.fm' }],
};

const rawUserWithWallet: RawPrivyUser = {
  id: 'did:privy:user-1',
  linked_accounts: [
    { type: 'email', address: 'artist@miso.fm' },
    {
      type: 'wallet',
      id: WALLET_ID,
      address: SUI_ADDRESS,
      chain_type: 'sui',
      wallet_client_type: 'privy',
      public_key: SUI_PUBLIC_KEY,
      delegated: false,
      recovery_method: 'privy-v2',
      wallet_index: 0,
      imported: false,
    },
  ],
};

type FakeSdkState = {
  initCalls: number;
  initError?: unknown;
  accessToken: string | null;
  identityToken: string | null;
  user: RawPrivyUser;
  userGetError?: unknown;
  userRefreshError?: unknown;
  sendCodeCalls: string[];
  sendCodeError?: unknown;
  emailLoginCalls: Array<{ email: string; code: string }>;
  emailLoginError?: unknown;
  oauthGenerateCalls: Array<{ provider: string; redirectURI: string }>;
  oauthGenerateUrl: string;
  oauthGenerateError?: unknown;
  oauthLoginCalls: Array<{ code: string; state: string; provider?: string | undefined }>;
  oauthLoginError?: unknown;
  logoutCalls: Array<{ userId?: string } | undefined>;
  logoutError?: unknown;
  iframeUrl: string;
  iframeMessages: unknown[];
  messagePoster?: { postMessage(message: unknown, targetOrigin: string, transfer?: Transferable): void; reload(): void };
  signWithUserSignerCalls: Array<{ message: string }>;
  evmProviderRequests: Array<{ readonly method: string; readonly params?: ReadonlyArray<unknown> }>;
  evmProviderResult?: unknown;
  evmProviderError?: unknown;
};

const makeFakeSdk = (overrides: Partial<FakeSdkState> = {}) => {
  const state: FakeSdkState = {
    initCalls: 0,
    accessToken: 'access-token-1',
    identityToken: 'id-token-1',
    user: rawUserWithWallet,
    sendCodeCalls: [],
    emailLoginCalls: [],
    oauthGenerateCalls: [],
    oauthGenerateUrl: 'https://auth.privy.io/oauth/start?state=xyz',
    oauthLoginCalls: [],
    logoutCalls: [],
    iframeUrl: 'https://auth.privy.io/apps/test-app/embedded-wallets',
    iframeMessages: [],
    signWithUserSignerCalls: [],
    evmProviderRequests: [],
    evmProviderResult: EVM_SIGNATURE,
    ...overrides,
  };

  const sdk: PrivySdk = {
    initialize: async () => {
      state.initCalls += 1;
      if (state.initError !== undefined) throw state.initError;
    },
    setMessagePoster: (poster) => {
      state.messagePoster = poster;
    },
    getAccessToken: async () => state.accessToken,
    getIdentityToken: async () => state.identityToken,
    auth: {
      email: {
        sendCode: async (email) => {
          state.sendCodeCalls.push(email);
          if (state.sendCodeError !== undefined) throw state.sendCodeError;
        },
        loginWithCode: async (email, code) => {
          state.emailLoginCalls.push({ email, code });
          if (state.emailLoginError !== undefined) throw state.emailLoginError;
          return { user: state.user };
        },
      },
      oauth: {
        generateURL: async (provider, redirectURI) => {
          state.oauthGenerateCalls.push({ provider, redirectURI });
          if (state.oauthGenerateError !== undefined) throw state.oauthGenerateError;
          return { url: state.oauthGenerateUrl };
        },
        loginWithCode: async (code, stateCode, provider) => {
          state.oauthLoginCalls.push({ code, state: stateCode, provider });
          if (state.oauthLoginError !== undefined) throw state.oauthLoginError;
          return { user: state.user };
        },
      },
      logout: async (opts) => {
        state.logoutCalls.push(opts);
        if (state.logoutError !== undefined) throw state.logoutError;
      },
    },
    user: {
      get: async () => {
        if (state.userGetError !== undefined) throw state.userGetError;
        return { user: state.user };
      },
      refreshUser: async () => {
        if (state.userRefreshError !== undefined) throw state.userRefreshError;
        return { user: state.user };
      },
    },
    embeddedWallet: {
      getURL: () => state.iframeUrl,
      onMessage: (event) => {
        state.iframeMessages.push(event);
      },
      signWithUserSigner: async (opts) => {
        state.signWithUserSignerCalls.push(opts);
        return { signature: 'user-signer-sig' };
      },
      getProvider: async () => ({
        request: async (args) => {
          state.evmProviderRequests.push(args);
          if (state.evmProviderError !== undefined) throw state.evmProviderError;
          return state.evmProviderResult;
        },
      }),
    },
  };

  return { sdk, state };
};

const makeFakeWalletApi = () => {
  const calls = {
    create: [] as Array<{ chain_type: 'sui' | 'ethereum' }>,
    rawSign: [] as Array<{ wallet_id: string; hash: `0x${string}` }>,
    getWallet: [] as Array<{ wallet_id: string }>,
    updateWallet: [] as Array<{ wallet_id: string; additional_signers: Array<{ signer_id: string; override_policy_ids: string[] }> }>,
  };
  let existingSigners: Array<{ signer_id: string; override_policy_ids?: string[] }> = [];
  let rawSignResult: { data?: { encoding?: string; signature?: string } } = {
    data: { encoding: 'hex', signature: `0x${'ab'.repeat(64)}` },
  };
  let createError: unknown;
  let onCreate: (() => void) | undefined;

  const walletApi: PrivyWalletApi = {
    create: async (_sdk, input) => {
      calls.create.push(input.request);
      if (createError !== undefined) throw createError;
      onCreate?.();
      return { id: WALLET_ID, address: SUI_ADDRESS, chain_type: 'sui' };
    },
    rawSign: async (_sdk, sign, input) => {
      await sign({ message: 'auth-payload' });
      calls.rawSign.push({ wallet_id: input.wallet_id, hash: input.params.hash });
      return rawSignResult;
    },
    getWallet: async (_sdk, input) => {
      calls.getWallet.push(input);
      return { additional_signers: existingSigners };
    },
    updateWallet: async (_sdk, target, sign, input) => {
      await sign({ message: 'update-payload' });
      calls.updateWallet.push({ wallet_id: target.wallet_id, additional_signers: input.additional_signers });
      return { id: target.wallet_id };
    },
  };

  return {
    walletApi,
    calls,
    setExistingSigners: (s: typeof existingSigners) => {
      existingSigners = s;
    },
    setRawSignResult: (r: typeof rawSignResult) => {
      rawSignResult = r;
    },
    setCreateError: (e: unknown) => {
      createError = e;
    },
    setOnCreate: (fn: () => void) => {
      onCreate = fn;
    },
  };
};

describe('toPrivyUser', () => {
  test('converts wallet, email, google, apple, and unknown linked accounts and works with emailOf and suiWalletAccount', () => {
    const user = toPrivyUser({
      id: 'did:privy:u1',
      linked_accounts: [
        { type: 'email', address: 'a@miso.fm' },
        { type: 'email', address: 'second@miso.fm' },
        { type: 'google_oauth', email: 'g@miso.fm', subject: 'sub-g', name: 'G' },
        { type: 'google_oauth', email: 'g2@miso.fm', subject: 'sub-g2' },
        { type: 'apple_oauth', email: 'ap@miso.fm', subject: 'sub-a' },
        { type: 'apple_oauth', subject: 'sub-a2' },
        {
          type: 'wallet',
          id: WALLET_ID,
          address: SUI_ADDRESS,
          chain_type: 'sui',
          wallet_client_type: 'privy',
          public_key: SUI_PUBLIC_KEY,
          delegated: true,
          recovery_method: 'privy-v2',
          wallet_index: 0,
          imported: false,
        },
        { type: 'wallet', address: '0x1234', chain_type: 'ethereum' },
        { type: 'passkey', credential_id: 'cred-1' },
        null,
      ],
    });

    expect(user.id).toBe('did:privy:u1');
    expect(user.email).toEqual({ address: 'a@miso.fm' });
    expect(user.google).toEqual({ email: 'g@miso.fm', subject: 'sub-g', name: 'G' });
    expect(user.apple).toEqual({ email: 'ap@miso.fm', subject: 'sub-a' });
    expect(emailOf(user)).toEqual(Option.some('a@miso.fm'));
    expect(suiWalletAccount(user.linkedAccounts)).toEqual(Option.some({ address: SUI_ADDRESS, publicKey: Option.some(SUI_PUBLIC_KEY) }));
    expect(user.linkedAccounts).toHaveLength(9);
  });
});

describe('PrivyBrowserClient', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', 'https://app.test/');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  test('restore returns None when no access token exists and initializes sdk once', async () => {
    const { sdk, state } = makeFakeSdk({ accessToken: null });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    const first = await Effect.runPromise(client.restore);
    const second = await Effect.runPromise(client.restore);
    expect(first).toEqual(Option.none());
    expect(second).toEqual(Option.none());
    expect(state.initCalls).toBe(1);
  });

  test('restore retries initialization if an earlier initialize failed', async () => {
    const { sdk, state } = makeFakeSdk({ initError: new Error('offline'), accessToken: null });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    const failed = await Effect.runPromiseExit(client.restore);
    expect(Exit.isFailure(failed)).toBe(true);

    state.initError = undefined;
    const ok = await Effect.runPromise(client.restore);
    expect(ok).toEqual(Option.none());
    expect(state.initCalls).toBe(2);
  });

  test('restore loads existing session when access token is present', async () => {
    const { sdk } = makeFakeSdk();
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    const restored = await Effect.runPromise(client.restore);
    expect(Option.isSome(restored)).toBe(true);
    if (Option.isSome(restored)) {
      expect(restored.value.id).toBe('did:privy:user-1');
    }
  });

  test('restore treats 401/403 from user.get as signed out, and fails on 5xx', async () => {
    const { sdk, state } = makeFakeSdk({ userGetError: Object.assign(new Error('expired'), { status: 401 }) });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    expect(await Effect.runPromise(client.restore)).toEqual(Option.none());

    state.userGetError = Object.assign(new Error('down'), { status: 503 });
    const exit = await Effect.runPromiseExit(client.restore);
    expect(exit._tag === 'Failure' && exit.cause.reasons[0]?._tag === 'Fail' && exit.cause.reasons[0].error).toBeInstanceOf(PrivyCallFailed);
  });

  test('restore completes OAuth callback from URL params and strips them from history', async () => {
    window.history.replaceState(
      null,
      '',
      'https://app.test/callback?keep=1&privy_oauth_code=code-123&privy_oauth_state=state-456&privy_oauth_provider=google',
    );
    const { sdk, state } = makeFakeSdk({ accessToken: null });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    const restored = await Effect.runPromise(client.restore);
    expect(Option.isSome(restored)).toBe(true);
    expect(state.oauthLoginCalls).toEqual([{ code: 'code-123', state: 'state-456', provider: 'google' }]);
    expect(window.location.href).toBe('https://app.test/callback?keep=1');
  });

  test('sendCode and loginWithCode map Privy errors to PrivyFailure', async () => {
    const { sdk, state } = makeFakeSdk();
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    await Effect.runPromise(client.sendCode('artist@miso.fm'));
    expect(state.sendCodeCalls).toEqual(['artist@miso.fm']);

    const user = await Effect.runPromise(client.loginWithCode('artist@miso.fm', '123456'));
    expect(user.id).toBe('did:privy:user-1');
    expect(state.emailLoginCalls).toEqual([{ email: 'artist@miso.fm', code: '123456' }]);

    state.emailLoginError = Object.assign(new Error('bad'), { code: 'invalid_credentials' });
    const badCode = await Effect.runPromiseExit(client.loginWithCode('artist@miso.fm', '000000'));
    expect(badCode._tag === 'Failure' && badCode.cause.reasons[0]?._tag === 'Fail' && badCode.cause.reasons[0].error._tag).toBe('WrongCode');

    state.sendCodeError = new Error('network');
    const notSent = await Effect.runPromiseExit(client.sendCode('artist@miso.fm'));
    expect(notSent._tag === 'Failure' && notSent.cause.reasons[0]?._tag === 'Fail' && notSent.cause.reasons[0].error._tag).toBe('CodeNotSent');
  });

  test('initOAuth generates URL and navigates with window.location.assign', async () => {
    const { sdk, state } = makeFakeSdk();
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));
    const assigned: string[] = [];
    const origAssign = window.location.assign.bind(window.location);
    Object.defineProperty(window.location, 'assign', {
      configurable: true,
      value: (url: string) => assigned.push(url),
    });

    try {
      await Effect.runPromise(client.initOAuth('google'));
      expect(state.oauthGenerateCalls).toEqual([{ provider: 'google', redirectURI: 'https://app.test/' }]);
      expect(assigned).toEqual([state.oauthGenerateUrl]);

      await Effect.runPromise(client.initOAuth('apple', 'https://app.test/return'));
      expect(state.oauthGenerateCalls[1]).toEqual({ provider: 'apple', redirectURI: 'https://app.test/return' });
    } finally {
      Object.defineProperty(window.location, 'assign', { configurable: true, value: origAssign });
    }
  });

  test('createSuiWallet is idempotent and serializes concurrent calls', async () => {
    const { sdk, state } = makeFakeSdk({ user: rawUserWithoutWallet });
    const wallets = makeFakeWalletApi();
    wallets.setOnCreate(() => {
      state.user = rawUserWithWallet;
    });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk, walletApi: wallets.walletApi }));

    const [a, b] = await Effect.runPromise(Effect.all([client.createSuiWallet(), client.createSuiWallet()], { concurrency: 'unbounded' }));
    expect(wallets.calls.create).toEqual([{ chain_type: 'sui' }]);
    expect(Option.isSome(suiWalletAccount(a.linkedAccounts))).toBe(true);
    expect(Option.isSome(suiWalletAccount(b.linkedAccounts))).toBe(true);

    // Calling again does not call walletApi.create
    const c = await Effect.runPromise(client.createSuiWallet());
    expect(wallets.calls.create).toHaveLength(1);
    expect(c.id).toBe('did:privy:user-1');
  });

  test('getIdentityToken and getAccessToken return Option', async () => {
    const { sdk, state } = makeFakeSdk({ identityToken: 'id-1', accessToken: 'acc-1' });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    expect(await Effect.runPromise(client.getIdentityToken())).toEqual(Option.some('id-1'));
    expect(await Effect.runPromise(client.getAccessToken())).toEqual(Option.some('acc-1'));

    state.identityToken = null;
    state.accessToken = null;
    expect(await Effect.runPromise(client.getIdentityToken())).toEqual(Option.none());
    expect(await Effect.runPromise(client.getAccessToken())).toEqual(Option.none());
  });

  test('signRawHash mounts hidden iframe once, forwards messages, and signs via rawSign', async () => {
    const { sdk, state } = makeFakeSdk({ user: rawUserWithWallet });
    const wallets = makeFakeWalletApi();
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk, walletApi: wallets.walletApi }));

    const hash = `0x${'22'.repeat(32)}` as const;
    const sig = await Effect.runPromise(client.signRawHash(SUI_SHORT, hash));
    expect(sig).toBe(`0x${'ab'.repeat(64)}`);
    expect(wallets.calls.rawSign).toEqual([{ wallet_id: WALLET_ID, hash }]);
    expect(state.signWithUserSignerCalls).toEqual([{ message: 'auth-payload' }]);

    // Hidden iframe mounted once
    const iframes = document.querySelectorAll('iframe');
    expect(iframes).toHaveLength(1);
    expect(iframes[0]?.src).toBe(state.iframeUrl);

    // Message forwarding: matching origin + privy: event (object and JSON string), ignoring wrong origin / invalid JSON / non-privy event
    window.dispatchEvent(new MessageEvent('message', { origin: 'https://evil.test', data: { event: 'privy:iframe:ready', id: '1' } }));
    window.dispatchEvent(new MessageEvent('message', { origin: 'https://auth.privy.io', data: 'not-json' }));
    window.dispatchEvent(new MessageEvent('message', { origin: 'https://auth.privy.io', data: { event: 'other:event' } }));
    window.dispatchEvent(new MessageEvent('message', { origin: 'https://auth.privy.io', data: { event: 'privy:iframe:ready', id: '2' } }));
    window.dispatchEvent(new MessageEvent('message', { origin: 'https://auth.privy.io', data: JSON.stringify({ event: 'privy:user-signer:sign', id: '3' }) }));
    expect(state.iframeMessages).toEqual([
      { event: 'privy:iframe:ready', id: '2' },
      { event: 'privy:user-signer:sign', id: '3' },
    ]);

    // Poster postMessage & reload work
    state.messagePoster?.postMessage('ping', '*');
    state.messagePoster?.postMessage('ping2', 'https://auth.privy.io');
    state.messagePoster?.reload();

    // Second sign reuses cached user & already-mounted iframe
    await Effect.runPromise(client.signRawHash(SUI_ADDRESS, hash));
    expect(document.querySelectorAll('iframe')).toHaveLength(1);

    // Invalid rawSign response fails with PrivyCallFailed
    wallets.setRawSignResult({ data: { encoding: 'base64' } });
    const badSig = await Effect.runPromiseExit(client.signRawHash(SUI_ADDRESS, hash));
    expect(badSig._tag === 'Failure' && badSig.cause.reasons[0]?._tag === 'Fail' && badSig.cause.reasons[0].error.call).toBe('signRawHash');

    // Unknown wallet fails with PrivyCallFailed
    const missing = await Effect.runPromiseExit(client.signRawHash('0xdeadbeef', hash));
    expect(missing._tag === 'Failure' && missing.cause.reasons[0]?._tag === 'Fail' && missing.cause.reasons[0].error.call).toBe('signRawHash');
  });

  test('addSigners and removeSigners update additional_signers via walletApi', async () => {
    const { sdk } = makeFakeSdk({ user: rawUserWithWallet });
    const wallets = makeFakeWalletApi();
    wallets.setExistingSigners([{ signer_id: 'existing-signer' }]);
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk, walletApi: wallets.walletApi }));

    // Empty signers fails
    const empty = await Effect.runPromiseExit(client.addSigners({ address: SUI_ADDRESS, signers: [] }));
    expect(empty._tag === 'Failure' && empty.cause.reasons[0]?._tag === 'Fail' && empty.cause.reasons[0].error.call).toBe('addSigners');

    await Effect.runPromise(
      client.addSigners({
        address: SUI_ADDRESS,
        signers: [{ signerId: 'quorum-1', policyIds: ['pol-1'] }, { signerId: 'quorum-2' }],
      }),
    );
    expect(wallets.calls.updateWallet[0]).toEqual({
      wallet_id: WALLET_ID,
      additional_signers: [
        { signer_id: 'existing-signer', override_policy_ids: [] },
        { signer_id: 'quorum-1', override_policy_ids: ['pol-1'] },
        { signer_id: 'quorum-2', override_policy_ids: [] },
      ],
    });

    await Effect.runPromise(client.removeSigners({ address: SUI_ADDRESS }));
    expect(wallets.calls.updateWallet[1]).toEqual({
      wallet_id: WALLET_ID,
      additional_signers: [],
    });
  });

  test('logout clears cached user and passes userId when signed in', async () => {
    const { sdk, state } = makeFakeSdk({ user: rawUserWithWallet });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    await Effect.runPromise(client.logout());
    expect(state.logoutCalls[0]).toBeUndefined();

    await Effect.runPromise(client.restore);
    await Effect.runPromise(client.logout());
    expect(state.logoutCalls[1]).toEqual({ userId: 'did:privy:user-1' });
  });

  test('PrivyBrowserClient.layer provides the service in Effect', async () => {
    const { sdk } = makeFakeSdk({ identityToken: 'layer-token' });
    const token = await Effect.runPromise(
      Effect.gen(function* () {
        const privy = yield* PrivyBrowserClient;
        return yield* privy.getIdentityToken();
      }).pipe(Effect.provide(PrivyBrowserClient.layer({ appId: 'test-app', sdk }))),
    );
    expect(token).toEqual(Option.some('layer-token'));
  });

  test('makePrivyClient constructs real js-sdk-core Privy when sdk is not overridden', async () => {
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', clientId: 'test-client' }));
    expect(typeof client.sendCode).toBe('function');
  });

  test('createEvmWallet is idempotent and serializes concurrent calls', async () => {
    const rawUserWithEvm: RawPrivyUser = {
      id: 'did:privy:user-1',
      linked_accounts: [
        { type: 'email', address: 'trader@kami.trade' },
        {
          type: 'wallet',
          id: EVM_WALLET_ID,
          address: EVM_ADDRESS,
          chain_type: 'ethereum',
          wallet_client_type: 'privy',
        },
      ],
    };
    const { sdk, state } = makeFakeSdk({ user: rawUserWithoutWallet });
    const wallets = makeFakeWalletApi();
    wallets.setOnCreate(() => {
      state.user = rawUserWithEvm;
    });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk, walletApi: wallets.walletApi }));

    const [a, b] = await Effect.runPromise(Effect.all([client.createEvmWallet(), client.createEvmWallet()], { concurrency: 'unbounded' }));
    expect(wallets.calls.create).toEqual([{ chain_type: 'ethereum' }]);
    expect(evmWalletAccount(a.linkedAccounts)).toEqual(Option.some({ address: EVM_ADDRESS, id: Option.some(EVM_WALLET_ID) }));
    expect(evmWalletAccount(b.linkedAccounts)).toEqual(Option.some({ address: EVM_ADDRESS, id: Option.some(EVM_WALLET_ID) }));

    // Calling again is a no-op
    await Effect.runPromise(client.createEvmWallet());
    expect(wallets.calls.create).toHaveLength(1);
  });

  test('signEvmMessage and signEvmTypedData mount iframe, normalize EIP712Domain + bigint, and verify 65-byte sig', async () => {
    const rawUserWithEvm: RawPrivyUser = {
      id: 'did:privy:user-1',
      linked_accounts: [
        {
          type: 'wallet',
          id: EVM_WALLET_ID,
          address: EVM_ADDRESS.toUpperCase().replace('0X', '0x'),
          chain_type: 'ethereum',
          wallet_client: 'privy',
        },
      ],
    };
    const { sdk, state } = makeFakeSdk({ user: rawUserWithEvm });
    const client = await Effect.runPromise(makePrivyClient({ appId: 'test-app', sdk }));

    const personalSig = await Effect.runPromise(client.signEvmMessage(EVM_ADDRESS, 'hello kami'));
    expect(personalSig).toBe(EVM_SIGNATURE);
    expect(state.evmProviderRequests[0]).toEqual({
      method: 'personal_sign',
      params: ['hello kami', EVM_ADDRESS.toUpperCase().replace('0X', '0x')],
    });

    const typedSig = await Effect.runPromise(
      client.signEvmTypedData(EVM_ADDRESS, {
        domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 42161, verifyingContract: '0x0000000000000000000000000000000000000000' },
        types: {
          'HyperliquidTransaction:ApproveAgent': [
            { name: 'hyperliquidChain', type: 'string' },
            { name: 'nonce', type: 'uint64' },
          ],
        },
        primaryType: 'HyperliquidTransaction:ApproveAgent',
        message: { hyperliquidChain: 'Mainnet', nonce: 123456789n },
      }),
    );
    expect(typedSig).toBe(EVM_SIGNATURE);
    const req = state.evmProviderRequests[1];
    expect(req?.method).toBe('eth_signTypedData_v4');
    const parsed = JSON.parse(String(req?.params?.[1])) as ReturnType<typeof normalizeEip712TypedData>;
    expect(parsed.types.EIP712Domain).toEqual([
      { name: 'name', type: 'string' },
      { name: 'version', type: 'string' },
      { name: 'chainId', type: 'uint256' },
      { name: 'verifyingContract', type: 'address' },
    ]);
    expect(parsed.message.nonce).toBe('123456789');

    // Invalid signature length rejected
    state.evmProviderResult = '0x1234';
    const bad = await Effect.runPromiseExit(client.signEvmMessage(EVM_ADDRESS, 'bad'));
    expect(bad._tag === 'Failure' && bad.cause.reasons[0]?._tag === 'Fail' && bad.cause.reasons[0].error.call).toBe('signEvmMessage');

    // Logout tears down the mounted hidden iframe
    expect(document.querySelectorAll('iframe')).toHaveLength(1);
    await Effect.runPromise(client.logout());
    expect(document.querySelectorAll('iframe')).toHaveLength(0);
  });
});
