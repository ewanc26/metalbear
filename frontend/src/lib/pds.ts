/*
 * Client for the PDS this page is served from.
 *
 * The page is prerendered to static files, so everything here runs in the
 * browser against the same origin. That keeps the landing page honest: it
 * reports what the server actually answers right now rather than what was
 * true when the site was built.
 */

import { auth } from './stores/auth';
import type { Session } from './stores/auth';
import { adminAuth } from './stores/adminAuth';
import type { RegistrationOptions } from './webauthn';

export interface ServerInfo {
	did: string;
	availableUserDomains: string[];
	inviteCodeRequired?: boolean;
	contact?: { email?: string };
	links?: { privacyPolicy?: string; termsOfService?: string };
}

export interface AuthorizeInfo {
	client_id: string;
	scope: string;
	/**
	 * Scope this client was previously granted for the signed-in account,
	 * when there is one. Used to show which requested permissions are new.
	 * Absent for first-time authorizations or when there is no device
	 * session for the account.
	 */
	previous_scope?: string;
	/** Present only when the client's metadata document offers them. */
	client_name?: string;
	client_uri?: string;
	logo_uri?: string;
}

export interface RepoInfo {
	did: string;
	head: string;
	rev: string;
	active: boolean;
	status?: string;
}

export type RegistrationMode = 'open' | 'invite' | 'closed';

/** Operator branding published by /operator.json (issue #260). Colours are
 * already validated and default-resolved by the server. */
export interface Branding {
	serviceName: string;
	logoUrl: string;
	colors: {
		primary: string;
		primaryHover: string;
		onPrimary: string;
		error: string;
		warning: string;
		info: string;
		success: string;
	};
	background: { lightUrl: string; darkUrl: string };
	links: {
		homeUrl: string;
		supportUrl?: string;
		privacyPolicy?: string;
		termsOfService?: string;
	};
}

export interface OperatorInfo {
	branding?: Branding;
	operator?: { name?: string; email?: string; url?: string; supportUrl?: string };
	software?: {
		name?: string;
		version?: string;
		/** The SDK version this build is linked against. */
		wolframVersion?: string;
		/** Short git commit this build was compiled from. */
		commit?: string;
		/** UTC build timestamp, ISO 8601. */
		builtAt?: string;
		/**
		 * Where this build sits on the software release life cycle
		 * (https://en.wikipedia.org/wiki/Software_release_life_cycle):
		 * "pre-alpha" | "alpha" | "beta" | "rc" | "stable" by convention, set
		 * at build time via -DMETALBEAR_RELEASE_STAGE. Not validated against
		 * that list here — display whatever the server reports.
		 */
		releaseStage?: string;
		repository?: string;
		license?: string;
	};
	capabilities?: {
		multipartVideoUpload?: boolean;
		maxVideoBytes?: number;
		videoPartBytes?: number;
		/** False on builds without SMTP or with no mail transport configured. */
		emailVerificationAvailable?: boolean;
	};
	/**
	 * MetalBear-specific public signup policy (issue #258). Absent on older
	 * servers, in which case callers fall back to describeServer's lexicon
	 * field. The server remains authoritative either way.
	 */
	registration?: {
		mode?: RegistrationMode;
		inviteCodeRequired?: boolean;
		closed?: boolean;
	};
	/**
	 * Config-gated single-user restriction (issue #264). Published when the
	 * operator enables server.single_user / METALBEAR_SINGLE_USER: one resident
	 * account, no signup or admin UI, and no landing-page account enumeration.
	 * Absent on ordinary multi-account servers.
	 */
	singleUser?: boolean;
	/**
	 * Opt-in aggregate resource status (issue #267). Absent unless the operator
	 * enables [server] public_status / METALBEAR_PUBLIC_STATUS; never zeroed on
	 * opted-out hosts. All values are host/process aggregates, never accounts.
	 */
	publicStatus?: {
		uptimeSeconds?: number;
		workerThreads?: number;
		openFdCount?: number;
		rssBytes?: number;
		cpuLoad?: {
			oneMinute?: number;
			fiveMinute?: number;
			fifteenMinute?: number;
		};
		disk?: {
			filesystem?: {
				totalBytes?: number;
				usedBytes?: number;
				availableBytes?: number;
			};
			dataDirectoryBytes?: number;
			blobStoreBytes?: number;
		};
		storage?: {
			repoBytes?: number;
			blobBytes?: number;
		};
		firehose?: {
			sequence?: number;
			lastEventAgeSeconds?: number | null;
		};
		requests?: {
			total?: number;
			failed?: number;
			byRoute?: Record<string, { requests?: number; errors?: number }>;
		};
	};
	description?: string;
	development?: boolean;
}

export interface RelayStatus {
	/** Relay hostname, for display. */
	name: string;
	/** null while loading, false when the relay does not know this host. */
	known: boolean | null;
	seq: number | null;
	status: string | null;
}

export interface CreateAccountInput {
	handle: string;
	email: string;
	password: string;
	inviteCode?: string;
}

/** createAccount returns a session, but not the active flag the store wants. */
export interface CreateAccountResponse {
	accessJwt: string;
	refreshJwt: string;
	handle: string;
	did: string;
	didDoc?: Record<string, unknown>;
	emailAuthFactor?: boolean;
}

export interface HandleSuggestion {
	handle: string;
	method: string;
}

export interface HandleAvailability {
	available: boolean;
	suggestions: HandleSuggestion[];
}

export interface SessionResponse {
	accessJwt: string;
	refreshJwt: string;
	handle: string;
	did: string;
	didDoc?: Record<string, unknown>;
	email?: string;
	emailConfirmed?: boolean;
	emailAuthFactor?: boolean;
	active: boolean;
	status?: string;
}

export interface AppPassword {
	name: string;
	createdAt: string;
	privileged: boolean;
}

export interface CreateAppPasswordResponse {
	name: string;
	password: string;
	createdAt: string;
	privileged: boolean;
}

export interface ListAppPasswordsResponse {
	passwords: AppPassword[];
}

/** Relays worth asking about a host's federation state. */
export const RELAYS = [
	{ label: 'Bluesky', host: 'bsky.network' },
	{ label: 'Bluesky West', host: 'relay1.us-west.bsky.network' },
	{ label: 'Bluesky East', host: 'relay1.us-east.bsky.network' },
	{ label: 'Microcosm Montreal', host: 'relay.fire.hose.cam' },
	{ label: 'Microcosm France', host: 'relay3.fr.hose.cam' },
	{ label: 'Upcloud', host: 'relay.upcloud.world' }
] as const;

function currentSession(): Session | null {
	let val: Session | null = null;
	const unsub = auth.subscribe((s) => (val = s));
	unsub();
	return val;
}

/** An XRPC failure with the protocol error code preserved. The message is
 * the server's own explanation where it sent one, since that is what a person
 * reading the form needs; the code is for callers that branch on it. */
export class XrpcError extends Error {
	readonly code: string;
	readonly status: number;

	constructor(path: string, status: number, code: string, message?: string) {
		super(message || `${path}: ${status}${code ? ` ${code}` : ''}`);
		this.name = 'XrpcError';
		this.code = code;
		this.status = status;
	}
}

async function toError(path: string, res: Response): Promise<XrpcError> {
	let code = '';
	let message = '';
	try {
		const body = await res.json();
		if (typeof body?.error === 'string') code = body.error;
		if (typeof body?.message === 'string') message = body.message;
	} catch {
		/* A non-JSON error still carries its HTTP status. */
	}
	return new XrpcError(path, res.status, code, message);
}

interface SendOptions {
	method?: 'GET' | 'POST';
	params?: Record<string, string | string[] | undefined>;
	/** JSON-encoded unless it is already a Blob. */
	body?: unknown;
	contentType?: string;
	/** Attach the signed-in session's access token. */
	authed?: boolean;
	/** Return the Response itself, for CAR files and other binary bodies. */
	raw?: boolean;
}

/* One refresh at a time: several requests failing together on an expired
 * token should share a single refreshSession call, not race to rotate it. */
let refreshing: Promise<boolean> | null = null;

function refreshOnce(): Promise<boolean> {
	refreshing ??= refreshSession()
		.then((next) => {
			auth.refresh(toSession(next));
			return true;
		})
		.catch((err) => {
			/* A refused refresh token means the session is over; a network
			 * failure does not, so only the former signs the browser out. */
			if (err instanceof XrpcError && (err.status === 400 || err.status === 401)) auth.logout();
			return false;
		})
		.finally(() => (refreshing = null));
	return refreshing;
}

/* What an expired access token looks like: the server answers a bare 401 or
 * one of these codes. AuthFactorTokenRequired and the like are not here. */
const TOKEN_ERRORS = new Set([
	'',
	'ExpiredToken',
	'InvalidToken',
	'AuthenticationRequired',
	'AuthMissing'
]);

async function send<T>(path: string, opts: SendOptions = {}, retried = false): Promise<T> {
	const url = new URL(`/xrpc/${path}`, window.location.origin);
	for (const [k, v] of Object.entries(opts.params ?? {})) {
		if (v === undefined) continue;
		for (const one of Array.isArray(v) ? v : [v]) url.searchParams.append(k, one);
	}
	const headers: Record<string, string> = { accept: 'application/json' };
	let body: BodyInit | undefined;
	if (opts.body !== undefined) {
		if (opts.body instanceof Blob) {
			body = opts.body;
			headers['content-type'] = opts.contentType || opts.body.type || 'application/octet-stream';
		} else {
			body = JSON.stringify(opts.body);
			headers['content-type'] = 'application/json';
		}
	}
	const session = opts.authed ? currentSession() : null;
	if (opts.authed) {
		if (!session) throw new XrpcError(path, 401, 'AuthRequired', 'You are not signed in');
		headers.authorization = `Bearer ${session.accessJwt}`;
	}
	const res = await fetch(url, {
		method: opts.method ?? (opts.body === undefined ? 'GET' : 'POST'),
		headers,
		body
	});
	if (!res.ok) {
		const err = await toError(path, res);
		if (
			opts.authed &&
			!retried &&
			TOKEN_ERRORS.has(err.code) &&
			err.status === 401 &&
			(await refreshOnce())
		)
			return send<T>(path, opts, true);
		throw err;
	}
	if (opts.raw) return res as T;
	const text = await res.text();
	return (text ? JSON.parse(text) : {}) as T;
}

/** The auth store's shape from a server session response. */
export function toSession(s: SessionResponse): Session {
	return {
		accessJwt: s.accessJwt,
		refreshJwt: s.refreshJwt,
		handle: s.handle,
		did: s.did,
		email: s.email,
		emailConfirmed: s.emailConfirmed,
		emailAuthFactor: s.emailAuthFactor,
		active: s.active,
		status: s.status,
		didDoc: s.didDoc
	};
}

function xrpc<T>(path: string, params?: Record<string, string>): Promise<T> {
	return send<T>(path, { params });
}

/* A GET query with the session's Bearer token attached. */
function xrpcAuthed<T>(path: string, params?: SendOptions['params']): Promise<T> {
	return send<T>(path, { params, authed: true });
}

function xrpcPost<T>(path: string, body: unknown): Promise<T> {
	return send<T>(path, { body, authed: true });
}

/* Deliberately never attaches a session: used before sign-in and for flows
 * (createAccount, resetPassword) where a stale token must not ride along. */
function xrpcPostPlain<T>(path: string, body: unknown): Promise<T> {
	return send<T>(path, { body });
}

/*
 * /operator.json is MetalBear's own, not a protocol route: who runs the
 * instance and whether it is a testing one have no lexicon field. Reading it
 * here keeps the server config the single source of truth, rather than
 * duplicating operator details into this page where they would go stale.
 */
export async function operatorInfo(): Promise<OperatorInfo | null> {
	try {
		const res = await fetch(new URL('/operator.json', window.location.origin), {
			headers: { accept: 'application/json' }
		});
		if (!res.ok) return null;
		return (await res.json()) as OperatorInfo;
	} catch {
		return null;
	}
}

export function describeServer(): Promise<ServerInfo> {
	return xrpc<ServerInfo>('com.atproto.server.describeServer');
}

/*
 * The named failure reasons GET /oauth/authorize/info distinguishes (see
 * oauth_authorize_info's doc comment in oauth_routes.c): 'expired' (the
 * request_uri is unknown or its 5-minute PAR lifetime passed -- the only
 * one actually fixable by going back to the application and starting
 * over), 'client_mismatch' (a real, live request_uri, but for a different
 * client_id than the one asking -- not something retrying fixes),
 * 'invalid_request' (client_id/request_uri missing from the query
 * entirely), and 'server_error' (an internal failure building the
 * response, or this client couldn't reach/parse the server's response at
 * all -- worth a literal retry).
 */
export type AuthorizeInfoError = 'invalid_request' | 'expired' | 'client_mismatch' | 'server_error';

const AUTHORIZE_INFO_ERRORS: readonly AuthorizeInfoError[] = [
	'invalid_request',
	'expired',
	'client_mismatch',
	'server_error'
];

/*
 * What a pending OAuth authorization request is actually asking for --
 * requested scope, and the requesting client's display name/logo when its
 * metadata document offers them. Read-only: unlike approving the request,
 * this does not consume it, so the consent page can safely reload or retry.
 */
export async function authorizeInfo(
	clientId: string,
	requestUri: string,
	loginHint?: string
): Promise<{ ok: true; info: AuthorizeInfo } | { ok: false; error: AuthorizeInfoError }> {
	try {
		const url = new URL('/oauth/authorize/info', window.location.origin);
		url.searchParams.set('client_id', clientId);
		url.searchParams.set('request_uri', requestUri);
		if (loginHint) url.searchParams.set('login_hint', loginHint);
		const res = await fetch(url, { headers: { accept: 'application/json' } });
		if (!res.ok) {
			const body = (await res.json().catch(() => null)) as { error?: string } | null;
			const error =
				body?.error && AUTHORIZE_INFO_ERRORS.includes(body.error as AuthorizeInfoError)
					? (body.error as AuthorizeInfoError)
					: 'server_error';
			return { ok: false, error };
		}
		return { ok: true, info: (await res.json()) as AuthorizeInfo };
	} catch {
		return { ok: false, error: 'server_error' };
	}
}

export async function listRepos(): Promise<RepoInfo[]> {
	const { repos } = await xrpc<{ repos: RepoInfo[] }>('com.atproto.sync.listRepos', {
		limit: '100'
	});
	return repos ?? [];
}

export async function listReposPage(
	cursor?: string,
	limit = 50
): Promise<{ repos: RepoInfo[]; cursor?: string }> {
	const params: Record<string, string> = { limit: String(limit) };
	if (cursor) params.cursor = cursor;
	return xrpc<{ repos: RepoInfo[]; cursor?: string }>('com.atproto.sync.listRepos', params);
}

export async function health(): Promise<string | null> {
	try {
		const { version } = await xrpc<{ version: string }>('_health');
		return version ?? null;
	} catch {
		return null;
	}
}

/*
 * Ask each relay whether it is consuming this host.
 *
 * `seq` is the useful number: -1 means the relay knows the host but has never
 * ingested an event from it, which is what a host that is registered but not
 * actually federating looks like. A missing host answers HostNotFound.
 */
export async function relayStatus(hostname: string): Promise<RelayStatus[]> {
	return Promise.all(
		RELAYS.map(async ({ label, host }): Promise<RelayStatus> => {
			try {
				const res = await fetch(
					`https://${host}/xrpc/com.atproto.sync.getHostStatus?hostname=${encodeURIComponent(hostname)}`,
					{ headers: { accept: 'application/json' } }
				);
				if (!res.ok) return { name: label, known: false, seq: null, status: null };
				const body = (await res.json()) as { seq?: number; status?: string; error?: string };
				if (body.error) return { name: label, known: false, seq: null, status: null };
				return {
					name: label,
					known: true,
					seq: body.seq ?? null,
					status: body.status ?? null
				};
			} catch {
				/* A relay we cannot reach is unknown, not unhealthy: say so rather
				 * than implying anything about this server. */
				return { name: label, known: false, seq: null, status: null };
			}
		})
	);
}

/* ---- Auth / Session ---- */

/* Two-factor login (docs/totp.md): an account with TOTP on answers
 * AuthFactorTokenRequired until `authFactorToken` carries a current code or a
 * backup code. A successful factor check returns a trustedDeviceToken once;
 * sending it back later skips the factor until it expires or is revoked. */
export interface LoginFactors {
	authFactorToken?: string;
	trustedDeviceToken?: string;
}

export function createSession(
	identifier: string,
	password: string,
	factors: LoginFactors = {}
): Promise<SessionResponse & { trustedDeviceToken?: string }> {
	return xrpcPostPlain('com.atproto.server.createSession', { identifier, password, ...factors });
}

/*
 * Establish an OAuth device session: a browser-held cookie proving this
 * browser has presented this account's password, separate from (and not a
 * side effect of) the regular createSession JWT above. `GET /oauth/authorize`
 * checks this cookie, not the JWT, before it will mint an authorization code
 * -- a plain top-level page navigation with no Authorization header to carry
 * a bearer token, which is exactly what a bearer token is everywhere else.
 * Any page that signs a user in as part of approving an OAuth request must
 * call this too, or the "Approve" step has nothing to check and the flow
 * cannot complete.
 */
/* The device session needs the same second factor as createSession: a
 * two-factor account gets AuthFactorTokenRequired here too, and the factors
 * are passed through exactly as the password login sends them. */
export async function signInDevice(
	identifier: string,
	password: string,
	factors: LoginFactors = {}
): Promise<{ did: string }> {
	const res = await fetch(new URL('/oauth/signin', window.location.origin), {
		method: 'POST',
		headers: { 'content-type': 'application/json', accept: 'application/json' },
		body: JSON.stringify({ identifier, password, ...factors })
	});
	if (!res.ok) throw await toError('oauth/signin', res);
	return res.json() as Promise<{ did: string }>;
}

export interface DeviceSessionInfo {
	/** Every account currently signed in on this browser (a multi-account
	 *  host can have more than one device session at once). Empty when none. */
	subjects: string[];
	/** The most recently signed-in subject, or null if none. */
	did: string | null;
	/** Set only when a `loginHint` was passed to deviceSessions(): whether
	 *  THAT specific account (resolved server-side, so a handle and a DID
	 *  naming the same account agree) is among `subjects`. Null otherwise. */
	matchesHint: boolean | null;
}

/*
 * What OAuth device sessions this browser currently holds (see
 * signInDevice) -- read-only, no side effects. The consent page uses this to
 * send a user to sign in *before* rendering a consent screen it cannot
 * actually finish, rather than after: a regular JWT session (the `auth`
 * store) is not proof of a device session on its own.
 *
 * Passing `loginHint` also asks the server whether THAT specific account is
 * among the signed-in ones (`matchesHint`) -- checking that, not just
 * whether ANY session exists, is what actually closes the loop where an
 * authorize request for account A redirects back to this same consent page
 * having done nothing because a session for a DIFFERENT account B looked
 * like "signed in" to a caller that only checked for "any session at all".
 */
export async function deviceSessions(loginHint?: string): Promise<DeviceSessionInfo> {
	const empty = (matchesHint: boolean | null): DeviceSessionInfo => ({
		subjects: [],
		did: null,
		matchesHint
	});
	try {
		const url = new URL('/oauth/session', window.location.origin);
		if (loginHint) url.searchParams.set('login_hint', loginHint);
		const res = await fetch(url, { headers: { accept: 'application/json' } });
		if (!res.ok) return empty(loginHint ? false : null);
		const body = (await res.json()) as {
			subjects?: string[];
			did?: string;
			matches_hint?: boolean;
		};
		return {
			subjects: body.subjects ?? [],
			did: body.did ?? null,
			matchesHint: typeof body.matches_hint === 'boolean' ? body.matches_hint : null
		};
	} catch {
		return empty(loginHint ? false : null);
	}
}

/*
 * Sign out of one account's device session (`did` given) or every one of
 * them (omitted) -- see oauth_signout's doc comment in oauth_routes.c. Used
 * by the account picker's "not you?" affordance and by a full sign-out.
 */
export async function signOutDevice(did?: string): Promise<void> {
	await fetch(new URL('/oauth/signout', window.location.origin), {
		method: 'POST',
		headers: { 'content-type': 'application/json', accept: 'application/json' },
		body: JSON.stringify(did ? { did } : {})
	});
}

/* ---- Passkeys (WebAuthn) ----
 * Registration/listing/removal require a device session for `did` (see
 * oauth_routes.c's passkey_register_options and friends) -- the same
 * "already proved a password once" cookie signInDevice sets, checked here
 * implicitly since these are same-origin fetches and the cookie rides
 * along automatically. */

async function passkeyFetch<T>(path: string, body: unknown): Promise<T> {
	const res = await fetch(new URL(path, window.location.origin), {
		method: 'POST',
		headers: { 'content-type': 'application/json', accept: 'application/json' },
		body: JSON.stringify(body)
	});
	if (!res.ok) {
		const parsed = (await res.json().catch(() => null)) as { message?: string } | null;
		throw new Error(parsed?.message ?? `${path}: ${res.status}`);
	}
	return res.json() as Promise<T>;
}

export type PasskeyRegistrationOptions = RegistrationOptions;

export function passkeyRegisterOptions(did: string): Promise<PasskeyRegistrationOptions> {
	return passkeyFetch('/oauth/passkey/register/options', { did });
}

export function passkeyRegisterVerify(
	did: string,
	name: string | undefined,
	response: { id: string; response: { clientDataJSON: string; attestationObject: string } }
): Promise<{ ok: true }> {
	return passkeyFetch('/oauth/passkey/register/verify', {
		did,
		name,
		response: response.response
	});
}

export interface PasskeyAuthenticateOptions {
	available: boolean;
	challenge?: string;
	rpId?: string;
	userVerification?: string;
	allowCredentials?: Array<{ type: 'public-key'; id: string }>;
}

export function passkeyAuthenticateOptions(
	identifier: string
): Promise<PasskeyAuthenticateOptions> {
	return passkeyFetch('/oauth/passkey/authenticate/options', { identifier });
}

export function passkeyAuthenticateVerify(response: {
	id: string;
	response: { clientDataJSON: string; authenticatorData: string; signature: string };
}): Promise<{ did: string }> {
	return passkeyFetch('/oauth/passkey/authenticate/verify', response);
}

export interface PasskeyInfo {
	id: string;
	name?: string;
	createdAt: number;
	lastUsedAt?: number;
}

export async function passkeyList(did: string): Promise<PasskeyInfo[]> {
	const url = new URL('/oauth/passkey/list', window.location.origin);
	url.searchParams.set('did', did);
	const res = await fetch(url, { headers: { accept: 'application/json' } });
	if (!res.ok) throw new Error(`passkey/list: ${res.status}`);
	const body = (await res.json()) as { passkeys: PasskeyInfo[] };
	return body.passkeys;
}

export function passkeyRemove(did: string, id: string): Promise<void> {
	return passkeyFetch('/oauth/passkey/remove', { did, id });
}

/*
 * A full CAR export of the caller's own repo -- com.atproto.sync.getRepo is
 * a public, unauthenticated endpoint (any relay can sync any account; that
 * is the point of the protocol), so this is a thin convenience wrapper
 * around what the account owner could already curl themselves, not a
 * privileged operation. Returns a Blob the caller hands to an <a download>
 * or URL.createObjectURL.
 */
export async function downloadRepo(did: string): Promise<Blob> {
	const url = new URL('/xrpc/com.atproto.sync.getRepo', window.location.origin);
	url.searchParams.set('did', did);
	const res = await fetch(url, { headers: { accept: 'application/vnd.ipld.car' } });
	if (!res.ok) {
		const body = await res.json().catch(() => null);
		if (body?.error === 'RepoNotFound') {
			throw new Error(
				"Your repository is empty — there's nothing to export yet. Create a post or update your profile first."
			);
		}
		throw new Error(body?.message ?? `getRepo: ${res.status}`);
	}
	return res.blob();
}

export function getSession(): Promise<SessionResponse> {
	return xrpcAuthed<SessionResponse>('com.atproto.server.getSession');
}

/* refreshSession and deleteSession authenticate with the refresh token, not
 * the access token, so they bypass send()'s automatic refresh. */
async function withRefreshToken(path: string): Promise<Response> {
	const session = currentSession();
	if (!session) throw new XrpcError(path, 401, 'AuthRequired', 'You are not signed in');
	return fetch(new URL(`/xrpc/${path}`, window.location.origin), {
		method: 'POST',
		headers: { accept: 'application/json', authorization: `Bearer ${session.refreshJwt}` }
	});
}

export async function refreshSession(): Promise<SessionResponse> {
	const path = 'com.atproto.server.refreshSession';
	const res = await withRefreshToken(path);
	if (!res.ok) throw await toError(path, res);
	return res.json() as Promise<SessionResponse>;
}

export async function deleteSession(): Promise<void> {
	await withRefreshToken('com.atproto.server.deleteSession');
}

/* ---- App Passwords ---- */

export async function createAppPassword(
	name: string,
	privileged?: boolean
): Promise<CreateAppPasswordResponse> {
	return xrpcPost<CreateAppPasswordResponse>('com.atproto.server.createAppPassword', {
		name,
		privileged: privileged ?? false
	});
}

export async function listAppPasswords(): Promise<AppPassword[]> {
	/* listAppPasswords is registered as a query (GET-only) -- xrpcPost (which
	 * this used to call) gets refused with "Incorrect HTTP method for this
	 * endpoint", so this was silently broken until this fix. */
	const { passwords } = await xrpcAuthed<ListAppPasswordsResponse>(
		'com.atproto.server.listAppPasswords'
	);
	return passwords;
}

export async function revokeAppPassword(name: string): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.revokeAppPassword', { name });
}

/* ---- OAuth account management: connected apps, active devices ---- */

export interface DeviceInfo {
	sessionId: string;
	expiresAt: number;
}

export async function listDevices(): Promise<DeviceInfo[]> {
	const { devices } = await xrpcAuthed<{ devices: DeviceInfo[] }>(
		'com.metalbear.oauth.listDevices'
	);
	return devices;
}

export async function revokeDevice(sessionId: string): Promise<void> {
	await xrpcPost<Record<string, never>>('com.metalbear.oauth.revokeDevice', { sessionId });
}

export interface GrantInfo {
	clientId: string;
	scope: string;
	expiresAt: number;
}

export async function listGrants(): Promise<GrantInfo[]> {
	const { grants } = await xrpcAuthed<{ grants: GrantInfo[] }>('com.metalbear.oauth.listGrants');
	return grants;
}

export async function revokeGrant(clientId: string): Promise<void> {
	await xrpcPost<Record<string, never>>('com.metalbear.oauth.revokeGrant', { clientId });
}

/* ---- Password reset / change ----
 * requestPasswordReset and resetPassword are both unauthenticated per the
 * lexicon (the emailed token is the credential, not a session) -- used both
 * for a signed-out "forgot password" flow and, from the account page, as a
 * signed-in "change password" flow that just emails a code to the account's
 * own known address. xrpcPostPlain deliberately never attaches a session
 * token here. */

export async function requestPasswordReset(email: string): Promise<void> {
	await xrpcPostPlain<Record<string, never>>('com.atproto.server.requestPasswordReset', {
		email
	});
}

export async function resetPassword(token: string, password: string): Promise<void> {
	await xrpcPostPlain<Record<string, never>>('com.atproto.server.resetPassword', {
		token,
		password
	});
}

/* ---- Email update / verification ---- */

export async function requestEmailUpdate(): Promise<{ tokenRequired: boolean }> {
	return xrpcPost<{ tokenRequired: boolean }>('com.atproto.server.requestEmailUpdate', {});
}

/* `token` is required only when the current email is already confirmed --
 * see update_email in account_routes.c. Omit it for an unconfirmed email. */
export async function updateEmail(email: string, token?: string): Promise<void> {
	await xrpcPost<Record<string, never>>(
		'com.atproto.server.updateEmail',
		token ? { email, token } : { email }
	);
}

export async function requestEmailConfirmation(): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.requestEmailConfirmation', {});
}

export async function confirmEmail(email: string, token: string): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.confirmEmail', { email, token });
}

/* ---- Handle change ---- */

export async function updateHandle(handle: string): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.identity.updateHandle', { handle });
}

/* ---- Account deactivation / reactivation / deletion ---- */

export async function deactivateAccount(): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.deactivateAccount', {});
}

export async function activateAccount(): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.activateAccount', {});
}

export async function requestAccountDelete(): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.server.requestAccountDelete', {});
}

/*
 * First step of moving this account's identity to a different PDS (see
 * /account/migrate): emails a token that identity.signPlcOperation on this
 * server needs to co-sign the PLC operation the destination server
 * prepares. Requesting this has no effect on its own -- it doesn't change
 * where the account is hosted -- so it's safe to trigger from a guided UI.
 */
export async function requestPlcOperationSignature(): Promise<void> {
	await xrpcPost<Record<string, never>>('com.atproto.identity.requestPlcOperationSignature', {});
}

/* Unauthenticated per the lexicon: the token+password together are the
 * credential, matching how deleteAccount is implemented server-side (it
 * looks the account up by `did`, not by session). */
export async function deleteAccount(did: string, password: string, token: string): Promise<void> {
	await xrpcPostPlain<Record<string, never>>('com.atproto.server.deleteAccount', {
		did,
		password,
		token
	});
}

/* ---- Admin ----
 * com.atproto.admin.* is gated by HTTP Basic auth against a fixed "admin"
 * username and the server's configured METALBEAR_ADMIN_PASSWORD -- there is
 * no bearer session, so every call here carries the password directly
 * rather than going through xrpc()/xrpcPost()'s session-based auth. */

function currentAdminPassword(): string | null {
	let val: string | null = null;
	const unsub = adminAuth.subscribe((p) => (val = p));
	unsub();
	return val;
}

function adminAuthHeader(): string {
	const password = currentAdminPassword();
	if (!password) throw new Error('Not authenticated');
	return `Basic ${btoa(`admin:${password}`)}`;
}

async function throwAdminError(path: string, res: Response): Promise<never> {
	throw await toError(path, res);
}

/* Keep the protocol error and message on admin failures too: the new operator
 * forms need to show "useCount is required" or "did and cid are required",
 * not just a bare status, without changing the caller's auth model. */
async function adminFetch<T>(path: string, url: URL, init: RequestInit): Promise<T> {
	const res = await fetch(url, init);
	if (!res.ok) await throwAdminError(path, res);
	return res.json() as Promise<T>;
}

async function xrpcAdminQuery<T>(path: string, params?: Record<string, string>): Promise<T> {
	const url = new URL(`/xrpc/${path}`, window.location.origin);
	for (const [k, v] of Object.entries(params ?? {})) url.searchParams.set(k, v);
	return adminFetch<T>(path, url, {
		headers: { accept: 'application/json', authorization: adminAuthHeader() }
	});
}

async function xrpcAdminProcedure<T>(path: string, body: unknown): Promise<T> {
	return adminFetch<T>(path, new URL(`/xrpc/${path}`, window.location.origin), {
		method: 'POST',
		headers: {
			'content-type': 'application/json',
			accept: 'application/json',
			authorization: adminAuthHeader()
		},
		body: JSON.stringify(body)
	});
}

/* Verifies the given password against the server rather than just storing
 * it -- getInviteCodes is a harmless, side-effect-free admin query well
 * suited as an auth check. */
export async function adminLogin(password: string): Promise<void> {
	const url = new URL('/xrpc/com.atproto.admin.getInviteCodes', window.location.origin);
	url.searchParams.set('limit', '1');
	const res = await fetch(url, {
		headers: { accept: 'application/json', authorization: `Basic ${btoa(`admin:${password}`)}` }
	});
	if (!res.ok) throw new Error(res.status === 401 ? 'Incorrect admin password' : `${res.status}`);
	adminAuth.login(password);
}

export interface AdminAccountView {
	did: string;
	handle: string;
	email?: string;
	indexedAt: string;
	invitesDisabled?: boolean;
	emailConfirmedAt?: string;
	deactivatedAt?: string;
}

export async function adminGetAccountInfo(did: string): Promise<AdminAccountView> {
	return xrpcAdminQuery<AdminAccountView>('com.atproto.admin.getAccountInfo', { did });
}

export interface StatusAttr {
	applied: boolean;
	ref?: string;
}

export interface RepoRefSubject {
	$type: 'com.atproto.admin.defs#repoRef';
	did: string;
}

export interface StrongRefSubject {
	$type: 'com.atproto.repo.strongRef';
	uri: string;
	cid: string;
}

export interface RepoBlobRefSubject {
	$type: 'com.atproto.admin.defs#repoBlobRef';
	did: string;
	cid: string;
	recordUri?: string;
}

export type AdminSubject = RepoRefSubject | StrongRefSubject | RepoBlobRefSubject;

export interface SubjectStatus {
	subject: AdminSubject;
	takedown?: StatusAttr;
	/** Only meaningful for a repo subject; the server ignores it for records and blobs. */
	deactivated?: StatusAttr;
}

export async function adminGetSubjectStatus(did: string): Promise<SubjectStatus> {
	return xrpcAdminQuery<SubjectStatus>('com.atproto.admin.getSubjectStatus', { did });
}

/* The status query names its subject by did, uri or blob (a CID), depending on
 * the subject kind -- blob is deliberate, not cid. */
export async function adminGetSubjectStatusFor(params: {
	did?: string;
	uri?: string;
	blob?: string;
}): Promise<SubjectStatus> {
	return xrpcAdminQuery<SubjectStatus>('com.atproto.admin.getSubjectStatus', {
		...(params.did ? { did: params.did } : {}),
		...(params.uri ? { uri: params.uri } : {}),
		...(params.blob ? { blob: params.blob } : {})
	});
}

export async function adminSetSubjectStatus(
	subject: AdminSubject,
	status: { takedown?: StatusAttr; deactivated?: StatusAttr }
): Promise<{ subject: AdminSubject; takedown?: StatusAttr }> {
	return xrpcAdminProcedure('com.atproto.admin.updateSubjectStatus', { subject, ...status });
}

export async function adminSetTakedown(did: string, applied: boolean, ref?: string): Promise<void> {
	await xrpcAdminProcedure('com.atproto.admin.updateSubjectStatus', {
		subject: { $type: 'com.atproto.admin.defs#repoRef', did },
		takedown: { applied, ...(ref ? { ref } : {}) }
	});
}

export async function adminSetDeactivated(did: string, applied: boolean): Promise<void> {
	await xrpcAdminProcedure('com.atproto.admin.updateSubjectStatus', {
		subject: { $type: 'com.atproto.admin.defs#repoRef', did },
		deactivated: { applied }
	});
}

export interface AdminInviteCode {
	code: string;
	available: number;
	disabled: boolean;
	forAccount: string;
	createdBy: string;
	createdAt: string;
	uses: unknown[];
}

export async function adminGetInviteCodes(
	cursor?: string,
	limit = 100
): Promise<{ codes: AdminInviteCode[]; cursor?: string }> {
	return xrpcAdminQuery('com.atproto.admin.getInviteCodes', {
		limit: String(limit),
		...(cursor ? { cursor } : {})
	});
}

export async function adminDisableInviteCodes(codes: string[]): Promise<void> {
	await xrpcAdminProcedure('com.atproto.admin.disableInviteCodes', { codes });
}

export async function adminSetAccountInvitesEnabled(did: string, enabled: boolean): Promise<void> {
	await xrpcAdminProcedure(
		enabled ? 'com.atproto.admin.enableAccountInvites' : 'com.atproto.admin.disableAccountInvites',
		{ account: did }
	);
}

export interface CreateInviteCodeResponse {
	code: string;
}

export interface CreateInviteCodesResponse {
	codes: Array<{ account: string; codes: string[] }>;
}

export function adminCreateInviteCode(
	useCount: number,
	forAccount?: string
): Promise<CreateInviteCodeResponse> {
	return xrpcAdminProcedure('com.atproto.server.createInviteCode', {
		useCount,
		...(forAccount ? { forAccount } : {})
	});
}

export function adminCreateInviteCodes(
	codeCount: number,
	useCount: number,
	forAccounts?: string[]
): Promise<CreateInviteCodesResponse> {
	return xrpcAdminProcedure('com.atproto.server.createInviteCodes', {
		codeCount,
		useCount,
		...(forAccounts?.length ? { forAccounts } : {})
	});
}

export async function adminUpdateAccountPassword(did: string, password: string): Promise<void> {
	await xrpcAdminProcedure('com.atproto.admin.updateAccountPassword', { did, password });
}

/* The export is a plain tar, not JSON, so it needs its own fetch rather than
 * adminFetch. Check the content type before offering the body as a download. */
export async function adminExportAccountBundle(did: string): Promise<Blob> {
	const path = 'com.atproto.temp.exportAccountBundle';
	const url = new URL(`/xrpc/${path}`, window.location.origin);
	url.searchParams.set('did', did);
	const res = await fetch(url, {
		headers: { accept: 'application/x-tar', authorization: adminAuthHeader() }
	});
	if (!res.ok) await throwAdminError(path, res);
	const type = res.headers.get('content-type') ?? '';
	if (!type.includes('application/x-tar')) {
		throw new Error(`exportAccountBundle returned ${type || 'an unknown content type'}`);
	}
	return res.blob();
}

export async function adminSetRecordTakedown(
	uri: string,
	cid: string,
	applied: boolean,
	ref?: string
): Promise<void> {
	await adminSetSubjectStatus(
		{ $type: 'com.atproto.repo.strongRef', uri, cid },
		{ takedown: { applied, ...(ref ? { ref } : {}) } }
	);
}

export async function adminSetBlobTakedown(
	did: string,
	cid: string,
	applied: boolean,
	ref?: string
): Promise<void> {
	await adminSetSubjectStatus(
		{ $type: 'com.atproto.admin.defs#repoBlobRef', did, cid },
		{ takedown: { applied, ...(ref ? { ref } : {}) } }
	);
}

/* com.atproto.sync.requestCrawl is public, so neither helper attaches admin or
 * account credentials. The local route fans out to the server's configured
 * crawlers; the host variant mirrors the CLI's direct-to-relay call. */
export function requestCrawl(hostname: string): Promise<Record<string, never>> {
	return xrpcPostPlain<Record<string, never>>('com.atproto.sync.requestCrawl', { hostname });
}

export async function requestCrawlHost(host: string, hostname: string): Promise<void> {
	const path = 'com.atproto.sync.requestCrawl';
	const trimmed = host.trim().replace(/\/+$/, '');
	const origin = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
	const res = await fetch(new URL(`/xrpc/${path}`, origin), {
		method: 'POST',
		headers: { 'content-type': 'application/json', accept: 'application/json' },
		body: JSON.stringify({ hostname })
	});
	if (!res.ok) await throwAdminError(path, res);
}

/* Public, unauthenticated -- lets the admin lookup form accept a handle in
 * addition to a raw DID, and the signup form distinguish a genuinely free
 * handle (HandleNotFound) from a network or configuration failure. */
export async function resolveHandle(handle: string): Promise<string> {
	const { did } = await xrpcResult<{ did: string }>('com.atproto.identity.resolveHandle', {
		handle
	});
	return did;
}

/* ------------------------------------------------------------------ */
/* Public repo browser (issue #262)                                     */
/* ------------------------------------------------------------------ */

/** Like xrpc(); kept as a separate name because the repo browser and signup
 * import it to branch on the error code. */
export function xrpcResult<T>(path: string, params?: Record<string, string>): Promise<T> {
	return send<T>(path, { params });
}

/* ---- Public signup (issue #258) ---- */

export function createAccount(input: CreateAccountInput): Promise<CreateAccountResponse> {
	return xrpcPostPlain<CreateAccountResponse>('com.atproto.server.createAccount', input);
}

/**
 * MetalBear's own preflight check: exact host-label rules, reserved names and
 * local conflicts, plus suggestions when the handle is unavailable. resolveHandle
 * is still called by the form afterwards to catch handles in use elsewhere.
 */
export async function checkHandleAvailability(
	handle: string,
	email?: string
): Promise<HandleAvailability> {
	const body = await xrpcResult<{
		handle: string;
		result: { $type: string; suggestions?: HandleSuggestion[] };
	}>('com.atproto.temp.checkHandleAvailability', {
		handle,
		...(email ? { email } : {})
	});
	return {
		available: body.result.$type === 'com.atproto.temp.checkHandleAvailability#resultAvailable',
		suggestions: body.result.suggestions ?? []
	};
}

export interface RepoStatus {
	did: string;
	active: boolean;
	status?: string;
	rev?: string;
}

export interface DescribeRepo {
	did: string;
	handle: string;
	collections: string[];
	rev?: string;
	didDoc?: unknown;
	handleIsCorrect?: boolean;
}

export interface LatestCommit {
	cid: string;
	rev: string;
}

export interface RepoRecord {
	uri: string;
	cid: string;
	value: unknown;
}

export interface ListRecordsResult {
	records: RepoRecord[];
	cursor?: string;
}

export interface GetRecordResult {
	uri: string;
	cid: string;
	value: unknown;
}

export interface ListBlobsResult {
	cids: string[];
	cursor?: string;
}

export function repoStatus(did: string): Promise<RepoStatus> {
	return xrpcResult('com.atproto.sync.getRepoStatus', { did });
}

export function describeRepo(repo: string): Promise<DescribeRepo> {
	return xrpcResult('com.atproto.repo.describeRepo', { repo });
}

/** Empty repos have no commit; callers treat that as "no head yet". */
export function getLatestCommit(did: string): Promise<LatestCommit> {
	return xrpcResult('com.atproto.sync.getLatestCommit', { did });
}

export function listRecordsPage(
	repo: string,
	collection: string,
	limit: number,
	cursor?: string
): Promise<ListRecordsResult> {
	return xrpcResult('com.atproto.repo.listRecords', {
		repo,
		collection,
		limit: String(limit),
		...(cursor ? { cursor } : {})
	});
}

export function getRecord(
	repo: string,
	collection: string,
	rkey: string
): Promise<GetRecordResult> {
	return xrpcResult('com.atproto.repo.getRecord', { repo, collection, rkey });
}

export function listBlobsPage(
	did: string,
	limit: number,
	cursor?: string
): Promise<ListBlobsResult> {
	return xrpcResult('com.atproto.sync.listBlobs', {
		did,
		limit: String(limit),
		...(cursor ? { cursor } : {})
	});
}

/** Same-origin URL for a blob; getBlob itself forces download/CSP on the server. */
export function blobUrl(did: string, cid: string): string {
	const url = new URL('/xrpc/com.atproto.sync.getBlob', window.location.origin);
	url.searchParams.set('did', did);
	url.searchParams.set('cid', cid);
	return url.pathname + url.search;
}

/* ---- Two-factor login (uk.ewancroft.totp.*, docs/totp.md) ---- */

export function totpEnrol(): Promise<{ secret: string; uri: string }> {
	return xrpcPost('uk.ewancroft.totp.enrol', {});
}

export function totpConfirm(code: string): Promise<{ backupCodes: string[] }> {
	return xrpcPost('uk.ewancroft.totp.confirm', { code });
}

export async function totpDisable(password: string, code: string): Promise<void> {
	await xrpcPost('uk.ewancroft.totp.disable', { password, code });
}

/** Times are unix seconds, as the server stores them. */
export interface TrustedDevice {
	id: string;
	createdAt: number;
	expiresAt: number;
}

export async function listTrustedDevices(): Promise<TrustedDevice[]> {
	const { devices } = await xrpcAuthed<{ devices: TrustedDevice[] }>(
		'uk.ewancroft.totp.listTrustedDevices'
	);
	return devices ?? [];
}

export async function revokeTrustedDevice(id: string): Promise<void> {
	await xrpcPost('uk.ewancroft.totp.revokeTrustedDevice', { id });
}

/* ---- Identity ---- */

export interface IdentityInfo {
	did: string;
	handle: string;
	didDoc: Record<string, unknown>;
}

export function refreshIdentity(identifier: string): Promise<IdentityInfo> {
	return xrpcPost('com.atproto.identity.refreshIdentity', { identifier });
}

/* ---- Moving data in and out ---- */

export interface AccountStatus {
	activated: boolean;
	validDid: boolean;
	repoCommit: string;
	repoRev: string;
	repoBlocks: number;
	indexedRecords: number;
	privateStateValues: number;
	expectedBlobs: number;
	importedBlobs: number;
}

export function checkAccountStatus(): Promise<AccountStatus> {
	return xrpcAuthed('com.atproto.server.checkAccountStatus');
}

export async function importRepo(car: Blob): Promise<void> {
	await send('com.atproto.repo.importRepo', {
		body: car,
		contentType: 'application/vnd.ipld.car',
		authed: true
	});
}

export interface BlobRef {
	$type: 'blob';
	ref: { $link: string };
	mimeType: string;
	size: number;
}

export async function uploadBlob(file: Blob): Promise<BlobRef> {
	const { blob } = await send<{ blob: BlobRef }>('com.atproto.repo.uploadBlob', {
		body: file,
		authed: true
	});
	return blob;
}

export function listMissingBlobs(
	cursor?: string
): Promise<{ blobs: { cid: string; recordUri: string }[]; cursor?: string }> {
	return xrpcAuthed('com.atproto.repo.listMissingBlobs', { limit: '500', cursor });
}

/** A blob's bytes, for the media export. */
export async function fetchBlob(did: string, cid: string): Promise<Blob> {
	const res = await send<Response>('com.atproto.sync.getBlob', { params: { did, cid }, raw: true });
	return res.blob();
}

/* app.bsky.actor preferences are stored on the PDS, not the AppView, so they
 * belong in an export of the account. */
export function getPreferences(): Promise<{ preferences: unknown[] }> {
	return xrpcAuthed('app.bsky.actor.getPreferences');
}

export async function putPreferences(preferences: unknown[]): Promise<void> {
	await xrpcPost('app.bsky.actor.putPreferences', { preferences });
}

/* ---- Spaces (docs/spaces.md): private records, personal policy only ---- */

export const PERSONAL_SPACE_POLICY = 'com.atproto.personalspace.policy';

export interface SpaceView {
	space: string;
	repoRev?: string;
	spaceRev?: string;
}

export interface SpaceRecord {
	uri: string;
	cid: string;
	value?: unknown;
}

export async function listSpaces(): Promise<SpaceView[]> {
	const spaces: SpaceView[] = [];
	let cursor: string | undefined;
	do {
		const page = await xrpcAuthed<{ spaces: SpaceView[]; cursor?: string }>(
			'com.atproto.space.listSpaces',
			{ limit: '100', cursor }
		);
		spaces.push(...(page.spaces ?? []));
		cursor = page.cursor;
	} while (cursor);
	return spaces;
}

export function createSpace(spaceType: string, skey?: string): Promise<{ space: string }> {
	return xrpcPost('com.atproto.space.createSpace', {
		spaceType,
		skey: skey || undefined,
		policy: { $type: PERSONAL_SPACE_POLICY }
	});
}

export async function deleteSpace(space: string): Promise<void> {
	await xrpcPost('com.atproto.space.deleteSpace', { space });
}

export function listSpaceRecords(
	space: string,
	repo: string,
	cursor?: string
): Promise<{ records: SpaceRecord[]; cursor?: string }> {
	return xrpcAuthed('com.atproto.space.listRecords', { space, repo, limit: '100', cursor });
}

export function putSpaceRecord(
	space: string,
	repo: string,
	collection: string,
	rkey: string,
	record: unknown
): Promise<{ uri: string; cid: string }> {
	return xrpcPost('com.atproto.space.putRecord', { space, repo, collection, rkey, record });
}

export function createSpaceRecord(
	space: string,
	repo: string,
	collection: string,
	record: unknown
): Promise<{ uri: string; cid: string }> {
	return xrpcPost('com.atproto.space.createRecord', { space, repo, collection, record });
}

export async function deleteSpaceRecord(
	space: string,
	repo: string,
	collection: string,
	rkey: string
): Promise<void> {
	await xrpcPost('com.atproto.space.deleteRecord', { space, repo, collection, rkey });
}
