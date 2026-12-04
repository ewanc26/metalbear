<script lang="ts">
	import { resolve } from '$app/paths';
	import { auth } from '#lib/stores/auth.ts';
	import {
		getSession,
		requestPasswordReset,
		resetPassword,
		requestEmailUpdate,
		updateEmail,
		requestEmailConfirmation,
		confirmEmail,
		passkeyList,
		passkeyRegisterOptions,
		passkeyRegisterVerify,
		passkeyRemove
	} from '#lib/pds.ts';
	import type { SessionResponse, PasskeyInfo } from '#lib/pds.ts';
	import { createPasskey, isWebAuthnSupported } from '#lib/webauthn.ts';
	import { formatDate } from '#lib/format.ts';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';

	let session = $state<import('#lib/stores/auth.ts').Session | null>(null);
	let current = $state<SessionResponse | null>(null);
	let loading = $state(true);
	let loadError = $state('');

	auth.subscribe((s) => (session = s));

	onMount(async () => {
		if (!session) {
			goto(resolve('/login'));
			return;
		}
		try {
			current = await getSession();
			passkeys = await passkeyList(session.did).catch(() => []);
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Failed to load session';
		} finally {
			loading = false;
		}
	});

	/* ---- Password ---- */
	let pwStep = $state<'idle' | 'sent'>('idle');
	let pwToken = $state('');
	let pwNew = $state('');
	let pwPending = $state(false);
	let pwError = $state('');
	let pwDone = $state(false);

	async function requestPasswordChange() {
		if (!current?.email) return;
		pwError = '';
		pwPending = true;
		try {
			await requestPasswordReset(current.email);
			pwStep = 'sent';
		} catch (err) {
			pwError = err instanceof Error ? err.message : 'Failed to send reset code';
		} finally {
			pwPending = false;
		}
	}

	async function confirmPasswordChange(e: Event) {
		e.preventDefault();
		pwError = '';
		pwPending = true;
		try {
			await resetPassword(pwToken, pwNew);
			pwDone = true;
			pwStep = 'idle';
			pwToken = '';
			pwNew = '';
		} catch (err) {
			pwError = err instanceof Error ? err.message : 'Failed to change password';
		} finally {
			pwPending = false;
		}
	}

	/* ---- Email ---- */
	let emailStep = $state<'idle' | 'sent'>('idle');
	let emailNew = $state('');
	let emailToken = $state('');
	let emailPending = $state(false);
	let emailError = $state('');
	let emailDone = $state(false);

	/* updateEmail only requires a token when the CURRENT address is already
	 * confirmed (see updateEmail's comment in pds.ts) -- an unconfirmed
	 * current address can be replaced directly with no code at all. */
	async function requestEmailChange() {
		if (!current?.emailConfirmed) return;
		emailError = '';
		emailPending = true;
		try {
			await requestEmailUpdate();
			emailStep = 'sent';
		} catch (err) {
			emailError = err instanceof Error ? err.message : 'Failed to send update code';
		} finally {
			emailPending = false;
		}
	}

	async function submitEmailChange(e: Event) {
		e.preventDefault();
		emailError = '';
		emailPending = true;
		try {
			await updateEmail(emailNew, current?.emailConfirmed ? emailToken : undefined);
			current = await getSession();
			emailDone = true;
			emailStep = 'idle';
			emailNew = '';
			emailToken = '';
		} catch (err) {
			emailError = err instanceof Error ? err.message : 'Failed to update email';
		} finally {
			emailPending = false;
		}
	}

	/* ---- Email verification (confirming the CURRENT address) ---- */
	let verifyStep = $state<'idle' | 'sent'>('idle');
	let verifyToken = $state('');
	let verifyPending = $state(false);
	let verifyError = $state('');

	async function requestVerification() {
		verifyError = '';
		verifyPending = true;
		try {
			await requestEmailConfirmation();
			verifyStep = 'sent';
		} catch (err) {
			verifyError = err instanceof Error ? err.message : 'Failed to send verification code';
		} finally {
			verifyPending = false;
		}
	}

	async function submitVerification(e: Event) {
		e.preventDefault();
		if (!current?.email) return;
		verifyError = '';
		verifyPending = true;
		try {
			await confirmEmail(current.email, verifyToken);
			current = await getSession();
			verifyStep = 'idle';
			verifyToken = '';
		} catch (err) {
			verifyError = err instanceof Error ? err.message : 'Failed to verify email';
		} finally {
			verifyPending = false;
		}
	}

	/* ---- Passkeys ---- */
	let passkeys = $state<PasskeyInfo[]>([]);
	let passkeyName = $state('');
	let passkeyPending = $state(false);
	let passkeyError = $state('');
	let removingPasskeyId = $state<string | null>(null);

	async function addPasskey(e: Event) {
		e.preventDefault();
		if (!session) return;
		passkeyError = '';
		passkeyPending = true;
		try {
			const options = await passkeyRegisterOptions(session.did);
			const credential = await createPasskey(options);
			await passkeyRegisterVerify(session.did, passkeyName || undefined, credential);
			passkeys = await passkeyList(session.did);
			passkeyName = '';
		} catch (err) {
			passkeyError = err instanceof Error ? err.message : 'Failed to add passkey';
		} finally {
			passkeyPending = false;
		}
	}

	async function removePasskey(id: string) {
		if (!session) return;
		removingPasskeyId = id;
		passkeyError = '';
		try {
			await passkeyRemove(session.did, id);
			passkeys = passkeys.filter((p) => p.id !== id);
		} catch (err) {
			passkeyError = err instanceof Error ? err.message : 'Failed to remove passkey';
		} finally {
			removingPasskeyId = null;
		}
	}
</script>

<svelte:head>
	<title>Password, email & passkeys — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title mb-8">Password, email & passkeys</h1>

	{#if loading}
		<p class="text-sm text-slate-400">Loading…</p>
	{:else if loadError}
		<p class="alert-error">
			{loadError}
		</p>
	{:else if current}
		<!-- Password -->
		<section class="card mb-8">
			<h2 class="card-title mb-1">Password</h2>
			<p class="mb-4 text-sm text-slate-400">
				{#if current.email}
					We'll email a code to <span class="text-slate-300">{current.email}</span> to confirm the change.
				{:else}
					Add an email address before you can change your password from here.
				{/if}
			</p>

			{#if pwDone}
				<p class="alert-ok mb-4">Password changed.</p>
			{/if}

			{#if pwStep === 'idle'}
				<button onclick={requestPasswordChange} disabled={pwPending || !current.email} class="btn">
					{pwPending ? 'Sending…' : 'Change password'}
				</button>
			{:else}
				<form onsubmit={confirmPasswordChange} class="flex flex-col gap-4">
					<div class="flex flex-col gap-4 sm:flex-row">
						<input
							type="text"
							bind:value={pwToken}
							placeholder="Code"
							required
							autocomplete="one-time-code"
							class="input flex-1 px-4 py-2"
						/>
						<input
							type="password"
							bind:value={pwNew}
							placeholder="New password"
							required
							autocomplete="new-password"
							class="input flex-1 px-4 py-2"
						/>
					</div>
					<div class="flex items-center gap-3">
						<button type="submit" disabled={pwPending || !pwToken || !pwNew} class="btn-primary">
							{pwPending ? 'Changing…' : 'Confirm'}
						</button>
						<button
							type="button"
							onclick={() => (pwStep = 'idle')}
							class="text-sm text-slate-500 hover:text-slate-300"
						>
							Cancel
						</button>
					</div>
				</form>
			{/if}

			{#if pwError}
				<p class="alert-error mt-4">
					{pwError}
				</p>
			{/if}
		</section>

		<!-- Email -->
		<section class="card mb-8">
			<h2 class="card-title mb-1">Email</h2>
			<p class="mb-4 text-sm text-slate-400">
				Current: <span class="text-slate-300">{current.email ?? 'none on file'}</span>
				{#if current.email}
					{#if current.emailConfirmed}
						<span class="ml-2 text-xs text-emerald-400">confirmed</span>
					{:else}
						<span class="ml-2 text-xs text-amber-400">unconfirmed</span>
					{/if}
				{/if}
			</p>

			{#if current.email && !current.emailConfirmed}
				<div class="mb-6 border-b border-slate-800 pb-6">
					<p class="mb-3 text-sm text-slate-400">Verify your current address.</p>
					{#if verifyStep === 'idle'}
						<button onclick={requestVerification} disabled={verifyPending} class="btn">
							{verifyPending ? 'Sending…' : 'Send verification code'}
						</button>
					{:else}
						<form onsubmit={submitVerification} class="flex gap-3">
							<input
								type="text"
								bind:value={verifyToken}
								placeholder="Code"
								required
								autocomplete="one-time-code"
								class="input flex-1 px-4 py-2"
							/>
							<button type="submit" disabled={verifyPending || !verifyToken} class="btn-primary">
								Verify
							</button>
						</form>
					{/if}
					{#if verifyError}
						<p class="alert-error mt-3">
							{verifyError}
						</p>
					{/if}
				</div>
			{/if}

			{#if emailDone}
				<p class="alert-ok mb-4">Email updated.</p>
			{/if}

			<p class="mb-3 text-sm text-slate-400">Change your address.</p>
			{#if current.emailConfirmed && emailStep === 'idle'}
				<button onclick={requestEmailChange} disabled={emailPending} class="btn">
					{emailPending ? 'Sending…' : 'Change email'}
				</button>
			{:else}
				<form onsubmit={submitEmailChange} class="flex flex-col gap-4">
					<div class="flex flex-col gap-4 sm:flex-row">
						<input
							type="email"
							bind:value={emailNew}
							placeholder="new@example.com"
							required
							autocomplete="email"
							class="input flex-1 px-4 py-2"
						/>
						{#if current.emailConfirmed}
							<input
								type="text"
								bind:value={emailToken}
								placeholder="Code sent to current address"
								required
								autocomplete="one-time-code"
								class="input flex-1 px-4 py-2"
							/>
						{/if}
					</div>
					<div class="flex items-center gap-3">
						<button
							type="submit"
							disabled={emailPending || !emailNew || (current.emailConfirmed && !emailToken)}
							class="btn-primary"
						>
							{emailPending ? 'Updating…' : 'Save email'}
						</button>
						{#if current.emailConfirmed}
							<button
								type="button"
								onclick={() => (emailStep = 'idle')}
								class="text-sm text-slate-500 hover:text-slate-300"
							>
								Cancel
							</button>
						{/if}
					</div>
				</form>
			{/if}

			{#if emailError}
				<p class="alert-error mt-4">
					{emailError}
				</p>
			{/if}
		</section>

		<!-- Passkeys -->
		<section class="card mb-8">
			<h2 class="card-title mb-1">Passkeys</h2>
			<p class="mb-4 text-sm text-slate-400">
				Sign in without a password using a device passkey (fingerprint, face, or security key).
			</p>

			{#if !isWebAuthnSupported()}
				<p class="text-sm text-slate-500">This browser doesn't support passkeys.</p>
			{:else}
				{#if passkeys.length > 0}
					<ul class="mb-4 divide-y divide-slate-800">
						{#each passkeys as p (p.id)}
							<li class="list-row">
								<div>
									<span class="text-sm text-slate-200">{p.name ?? 'Unnamed passkey'}</span>
									<div class="mt-0.5 text-xs text-slate-500">
										Added {formatDate(p.createdAt)}
										{#if p.lastUsedAt}
											· last used {formatDate(p.lastUsedAt)}
										{/if}
									</div>
								</div>
								<button
									onclick={() => removePasskey(p.id)}
									disabled={removingPasskeyId === p.id}
									class="shrink-0 text-sm text-red-400 hover:text-red-300 disabled:opacity-50"
								>
									{removingPasskeyId === p.id ? 'Removing…' : 'Remove'}
								</button>
							</li>
						{/each}
					</ul>
				{/if}

				<form onsubmit={addPasskey} class="flex flex-col gap-4 sm:flex-row sm:items-start">
					<input
						type="text"
						bind:value={passkeyName}
						placeholder="Name this passkey (optional)"
						class="input flex-1 px-4 py-2"
					/>
					<button type="submit" disabled={passkeyPending} class="btn-primary shrink-0">
						{passkeyPending ? 'Adding…' : 'Add a passkey'}
					</button>
				</form>

				{#if passkeyError}
					<p class="alert-error mt-4">
						{passkeyError}
					</p>
				{/if}
			{/if}
		</section>
	{/if}

	<p class="mt-8 text-center text-sm text-slate-500">
		<a href={resolve('/account')} class="link">← Account settings</a>
	</p>
</main>
