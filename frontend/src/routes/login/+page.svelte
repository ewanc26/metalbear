<script lang="ts">
	import { resolve } from '$app/paths';
	import { auth } from '#lib/stores/auth.ts';
	import { safeRedirect } from '#lib/ui.ts';
	import {
		createSession,
		signInDevice,
		passkeyAuthenticateOptions,
		passkeyAuthenticateVerify,
		toSession,
		XrpcError
	} from '#lib/pds.ts';
	import { authenticateWithPasskey, isWebAuthnSupported } from '#lib/webauthn.ts';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import AuthShell from '#lib/components/AuthShell.svelte';

	let identifier = $state('');
	let password = $state('');
	let error = $state('');
	let loading = $state(false);
	let showPassword = $state(false);
	let passkeyPending = $state(false);

	let redirectTo = $state('');

	onMount(() => {
		redirectTo = safeRedirect(page.url.searchParams.get('redirect'));

		const unsub = auth.subscribe((s) => {
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- redirect target comes from the OAuth consent flow
			if (s) goto(redirectTo, { replaceState: true });
		});
		return unsub;
	});

	function isOauthRedirect(target: string): boolean {
		return target.startsWith('/oauth/consent');
	}

	/* A trusted-device token is per account, so it is kept under the
	 * identifier it was earned with. The server checks it against its own
	 * keyed hash; sending a stale one only means the code is asked for again. */
	const TRUST_KEY = 'metalbear_trusted_devices';
	function trustedTokens(): Record<string, string> {
		try {
			return JSON.parse(localStorage.getItem(TRUST_KEY) ?? '{}');
		} catch {
			return {};
		}
	}
	function rememberDevice(id: string, token: string) {
		localStorage.setItem(TRUST_KEY, JSON.stringify({ ...trustedTokens(), [id]: token }));
	}

	let needsCode = $state(false);
	let code = $state('');
	let trustDevice = $state(false);

	async function handleSubmit(e: Event) {
		e.preventDefault();
		error = '';
		loading = true;
		const id = identifier.trim().toLowerCase();
		try {
			const factors = {
				authFactorToken: needsCode ? code.replace(/\s+/g, '') : undefined,
				trustedDeviceToken: needsCode ? undefined : trustedTokens()[id]
			};
			const session = await createSession(identifier, password, factors);
			if (session.trustedDeviceToken && trustDevice) rememberDevice(id, session.trustedDeviceToken);
			/*
			 * Establish a device session on every password login, not just for
			 * the OAuth redirect: /account/security's passkey registration needs
			 * one however the user got there. It runs only after createSession
			 * has accepted the password and any second factor.
			 */
			await signInDevice(identifier, password, factors);
			auth.login(toSession(session));
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- redirect target comes from the OAuth consent flow
			goto(redirectTo);
		} catch (err) {
			if (err instanceof XrpcError && err.code === 'AuthFactorTokenRequired') {
				if (needsCode) error = err.message;
				needsCode = true;
				code = '';
			} else {
				error = err instanceof Error ? err.message : 'Login failed';
			}
		} finally {
			loading = false;
		}
	}

	/*
	 * Passkey sign-in only establishes an OAuth device session (the cookie
	 * /oauth/authorize checks) -- it has no equivalent of createSession's
	 * accessJwt/refreshJwt, so it cannot populate the `auth` store the rest
	 * of this app (account pages, etc.) depends on. Scoped to the OAuth
	 * consent redirect for that reason: that is the one flow a device
	 * session alone actually completes. A plain top-level login still needs
	 * a password (or a future JWT-issuance path bridged from a device
	 * session, which does not exist yet).
	 */
	async function handlePasskeySignIn() {
		if (!identifier) {
			error = 'Enter your handle or email first';
			return;
		}
		error = '';
		passkeyPending = true;
		try {
			const options = await passkeyAuthenticateOptions(identifier);
			if (!options.available || !options.challenge || !options.rpId) {
				error = 'No passkey is registered for this account';
				return;
			}
			const credential = await authenticateWithPasskey({
				challenge: options.challenge,
				rpId: options.rpId,
				userVerification: (options.userVerification as UserVerificationRequirement) ?? 'preferred',
				allowCredentials: options.allowCredentials ?? []
			});
			await passkeyAuthenticateVerify(credential);
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- redirect target comes from the OAuth consent flow
			goto(redirectTo);
		} catch (err) {
			error = err instanceof Error ? err.message : 'Passkey sign-in failed';
		} finally {
			passkeyPending = false;
		}
	}
</script>

<svelte:head>
	<title>Sign in — MetalBear</title>
</svelte:head>

<AuthShell title="Sign in" subtitle="Use your account handle or email and your password.">
	<form onsubmit={handleSubmit} class="flex flex-col gap-5">
		<div>
			<label for="identifier" class="label">Handle or email</label>
			<input
				id="identifier"
				type="text"
				bind:value={identifier}
				placeholder="alice.bsky.social"
				required
				autocomplete="username"
				class="input w-full px-4 py-2.5"
			/>
		</div>

		<div>
			<div class="mb-1.5 flex items-center justify-between">
				<label for="password" class="block text-sm font-medium text-slate-300">Password</label>
				<a href={resolve('/reset-password')} class="link text-xs">Forgot password?</a>
			</div>
			<div class="relative">
				<input
					id="password"
					type={showPassword ? 'text' : 'password'}
					bind:value={password}
					placeholder="Password"
					required
					autocomplete="current-password"
					class="input w-full px-4 py-2.5 pr-10"
				/>
				<button
					type="button"
					onclick={() => (showPassword = !showPassword)}
					class="absolute top-1/2 right-3 -translate-y-1/2 text-xs text-slate-500 hover:text-slate-300"
				>
					{showPassword ? 'Hide' : 'Show'}
				</button>
			</div>
		</div>

		{#if needsCode}
			<div>
				<label for="code" class="label">Two-factor code</label>
				<input
					id="code"
					bind:value={code}
					placeholder="123456 or a backup code"
					required
					autocomplete="one-time-code"
					inputmode="text"
					class="input w-full px-4 py-2.5 font-mono tracking-widest"
				/>
				<p class="mt-1.5 text-xs text-slate-500">
					Enter the code from your authenticator app, or one of your backup codes.
				</p>
				<label class="mt-3 flex items-center gap-2 text-sm text-slate-400">
					<input type="checkbox" bind:checked={trustDevice} class="accent-emerald-600" />
					Trust this browser and skip the code next time
				</label>
			</div>
		{/if}

		{#if error}
			<p class="alert-error">
				{error}
			</p>
		{/if}

		<button
			type="submit"
			disabled={loading || !identifier || !password || (needsCode && !code)}
			class="btn-primary mt-2 py-2.5"
		>
			{loading ? 'Signing in…' : needsCode ? 'Verify and sign in' : 'Sign in'}
		</button>

		{#if isOauthRedirect(redirectTo) && isWebAuthnSupported()}
			<button
				type="button"
				onclick={handlePasskeySignIn}
				disabled={passkeyPending || !identifier}
				class="btn py-2.5"
			>
				{passkeyPending ? 'Waiting for passkey…' : 'Sign in with a passkey instead'}
			</button>
		{/if}
	</form>

	<p class="mt-4 text-center text-sm text-slate-500">
		<a href={resolve('/')} class="link">← Back to status</a>
	</p>
</AuthShell>
