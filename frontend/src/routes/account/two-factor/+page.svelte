<script lang="ts">
	import { onMount } from 'svelte';
	import {
		totpEnrol,
		totpConfirm,
		totpDisable,
		listTrustedDevices,
		revokeTrustedDevice
	} from '#lib/pds.ts';
	import type { TrustedDevice } from '#lib/pds.ts';
	import { formatDate } from '#lib/format.ts';
	import { requireSession, errText, copyText, saveFile } from '#lib/ui.ts';

	let handle = $state('');

	/* The server has no "is two-factor on?" query. Enrolment refuses an
	 * account that already has it, and only an enrolled account earns trusted
	 * devices, so those two answers stand in for one. */
	let status = $state<'unknown' | 'on' | 'off'>('unknown');

	let devices = $state<TrustedDevice[]>([]);
	let devicesError = $state('');
	let revoking = $state<string | null>(null);

	onMount(async () => {
		const session = requireSession();
		if (!session) return;
		handle = session.handle;
		await loadDevices();
	});

	async function loadDevices() {
		devicesError = '';
		try {
			devices = await listTrustedDevices();
			if (devices.length) status = 'on';
		} catch (err) {
			devicesError = errText(err, 'Could not load trusted browsers');
		}
	}

	/* ---- Turning it on ---- */
	let enrolment = $state<{ secret: string; uri: string } | null>(null);
	let code = $state('');
	let pending = $state(false);
	let error = $state('');
	let backupCodes = $state<string[]>([]);
	let copied = $state('');

	async function start() {
		error = '';
		pending = true;
		try {
			enrolment = await totpEnrol();
			status = 'off';
		} catch (err) {
			const message = errText(err, 'Could not start set-up');
			if (/already on/i.test(message)) status = 'on';
			else error = message;
		} finally {
			pending = false;
		}
	}

	async function confirm(e: Event) {
		e.preventDefault();
		error = '';
		pending = true;
		try {
			const res = await totpConfirm(code.replace(/\s+/g, ''));
			backupCodes = res.backupCodes;
			enrolment = null;
			code = '';
			status = 'on';
		} catch (err) {
			error = errText(err, 'That code was not accepted');
		} finally {
			pending = false;
		}
	}

	async function copy(label: string, text: string) {
		if (await copyText(text)) {
			copied = label;
			setTimeout(() => (copied = ''), 2000);
		}
	}

	/* ---- Turning it off ---- */
	let offPassword = $state('');
	let offCode = $state('');
	let offPending = $state(false);
	let offError = $state('');
	let offDone = $state(false);

	async function disable(e: Event) {
		e.preventDefault();
		offError = '';
		offPending = true;
		try {
			await totpDisable(offPassword, offCode.replace(/\s+/g, ''));
			offDone = true;
			offPassword = offCode = '';
			status = 'off';
			backupCodes = [];
			devices = [];
		} catch (err) {
			offError = errText(err, 'Could not turn two-factor login off');
		} finally {
			offPending = false;
		}
	}

	async function revoke(id: string) {
		revoking = id;
		devicesError = '';
		try {
			await revokeTrustedDevice(id);
			devices = devices.filter((d) => d.id !== id);
		} catch (err) {
			devicesError = errText(err, 'Could not revoke that browser');
		} finally {
			revoking = null;
		}
	}

	function forgetThisBrowser() {
		localStorage.removeItem('metalbear_trusted_devices');
		forgotten = true;
	}
	let forgotten = $state(false);

	const grouped = (s: string) => s.match(/.{1,4}/g)?.join(' ') ?? s;
</script>

<svelte:head>
	<title>Two-factor login — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title">Two-factor login</h1>
	<p class="page-lede">
		With two-factor login on, signing in with your password also needs a six-digit code from an
		authenticator app. App passwords are separate credentials and skip the code, so revoke any you
		no longer use.
	</p>

	{#if backupCodes.length}
		<section class="card mb-6">
			<h2 class="card-title mb-1">Your backup codes</h2>
			<p class="alert-warn mb-4">
				These are shown once. Each works one time in place of a code, and they are the only way back
				in if you lose your authenticator. Store them somewhere safe now.
			</p>
			<ul class="code-box grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
				{#each backupCodes as c (c)}<li>{c}</li>{/each}
			</ul>
			<div class="mt-4 flex flex-wrap gap-3">
				<button class="btn" onclick={() => copy('codes', backupCodes.join('\n'))}>
					{copied === 'codes' ? 'Copied' : 'Copy'}
				</button>
				<button
					class="btn"
					onclick={() =>
						saveFile(
							`MetalBear backup codes for ${handle}\n\n${backupCodes.join('\n')}\n`,
							`${handle}-backup-codes.txt`
						)}
				>
					Download as text
				</button>
			</div>
		</section>
	{/if}

	<section class="card">
		<div class="mb-4 flex items-center justify-between gap-4">
			<h2 class="card-title">Authenticator app</h2>
			{#if status === 'on'}
				<span class="badge border-emerald-600/60 text-emerald-400">On</span>
			{:else if status === 'off'}
				<span class="badge">Off</span>
			{/if}
		</div>

		{#if status === 'on'}
			<p class="text-sm text-slate-400">
				Two-factor login is on for this account. To change authenticator, turn it off below and set
				it up again.
			</p>
		{:else if enrolment}
			<ol class="space-y-5 text-sm text-slate-300">
				<li>
					<p class="mb-2">
						<span class="text-slate-500">1.</span> Add this account to your authenticator app. On a phone,
						the button opens it directly; elsewhere, type the key in by hand.
					</p>
					<div class="flex flex-wrap items-center gap-3">
						<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -- otpauth: hands off to the authenticator app -->
						<a class="btn-primary" href={enrolment.uri}>Open in authenticator</a>
						<button class="btn" onclick={() => copy('uri', enrolment!.uri)}>
							{copied === 'uri' ? 'Copied' : 'Copy set-up link'}
						</button>
					</div>
					<p class="mt-3 mb-1 text-xs text-slate-500">Set-up key (time-based, 6 digits, 30 s)</p>
					<div class="flex items-center gap-3">
						<code class="code-box flex-1 text-sm tracking-wider">{grouped(enrolment.secret)}</code>
						<button class="btn" onclick={() => copy('secret', enrolment!.secret)}>
							{copied === 'secret' ? 'Copied' : 'Copy'}
						</button>
					</div>
				</li>
				<li>
					<p class="mb-2">
						<span class="text-slate-500">2.</span> Enter the code the app shows to finish. Nothing changes
						until this step succeeds.
					</p>
					<form onsubmit={confirm} class="flex flex-wrap gap-3">
						<input
							bind:value={code}
							placeholder="123456"
							inputmode="numeric"
							autocomplete="one-time-code"
							required
							class="input w-40 font-mono tracking-widest"
						/>
						<button class="btn-primary" disabled={pending || !code}>
							{pending ? 'Checking…' : 'Turn on'}
						</button>
						<button type="button" class="btn" onclick={() => (enrolment = null)}>Cancel</button>
					</form>
				</li>
			</ol>
		{:else}
			<p class="mb-4 text-sm text-slate-400">
				Works with any TOTP app: 1Password, Bitwarden, Aegis, Google Authenticator and the like.
			</p>
			<button class="btn-primary" onclick={start} disabled={pending}>
				{pending ? 'Starting…' : 'Set up two-factor login'}
			</button>
		{/if}

		{#if error}<p class="alert-error mt-4">{error}</p>{/if}
	</section>

	<section class="card">
		<h2 class="card-title mb-1">Trusted browsers</h2>
		<p class="mb-4 text-sm text-slate-400">
			Browsers where you ticked "trust this browser" skip the code until the trust expires. Revoking
			one takes effect at its next sign-in; it does not end sessions already open.
		</p>
		{#if devices.length}
			<ul class="divide-y divide-slate-800">
				{#each devices as d (d.id)}
					<li class="list-row">
						<div>
							<p class="font-mono text-sm text-slate-200">{d.id}</p>
							<p class="text-xs text-slate-500">
								Trusted {formatDate(d.createdAt)} · expires {formatDate(d.expiresAt)}
							</p>
						</div>
						<button
							class="btn-danger px-3 py-1.5"
							onclick={() => revoke(d.id)}
							disabled={revoking === d.id}
						>
							{revoking === d.id ? 'Revoking…' : 'Revoke'}
						</button>
					</li>
				{/each}
			</ul>
		{:else if !devicesError}
			<p class="text-sm text-slate-500">No trusted browsers.</p>
		{/if}
		{#if devicesError}<p class="alert-error mt-4">{devicesError}</p>{/if}
		<button class="btn mt-4" onclick={forgetThisBrowser} disabled={forgotten}>
			{forgotten ? 'This browser will ask for a code' : 'Forget this browser'}
		</button>
	</section>

	{#if status !== 'off' || offDone}
		<section class="card">
			<h2 class="card-title mb-1">Turn off</h2>
			<p class="mb-4 text-sm text-slate-400">
				Needs your password and a current code or a backup code, so a stolen session alone cannot
				remove it. Turning it off also revokes every trusted browser.
			</p>
			{#if offDone}
				<p class="alert-ok">Two-factor login is off.</p>
			{:else}
				<form onsubmit={disable} class="flex flex-col gap-3 sm:flex-row">
					<input
						type="password"
						bind:value={offPassword}
						placeholder="Password"
						autocomplete="current-password"
						required
						class="input flex-1"
					/>
					<input
						bind:value={offCode}
						placeholder="Code or backup code"
						autocomplete="one-time-code"
						required
						class="input flex-1 font-mono"
					/>
					<button class="btn-danger" disabled={offPending || !offPassword || !offCode}>
						{offPending ? 'Turning off…' : 'Turn off'}
					</button>
				</form>
			{/if}
			{#if offError}<p class="alert-error mt-4">{offError}</p>{/if}
		</section>
	{/if}
</main>
