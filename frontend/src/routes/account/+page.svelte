<script lang="ts">
	import { resolve } from '$app/paths';
	import { auth } from '#lib/stores/auth.ts';
	import { getSession, refreshSession, downloadRepo, toSession } from '#lib/pds.ts';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';

	let session = $state<import('#lib/stores/auth.ts').Session | null>(null);
	let current = $state<import('#lib/pds.ts').SessionResponse | null>(null);
	let error = $state('');
	let loading = $state(true);
	let downloadPending = $state(false);
	let downloadError = $state('');
	let registered = $state(false);
	let verifyEmail = $state(false);

	auth.subscribe((s) => (session = s));

	onMount(async () => {
		/* Read only in the browser: query parameters are unavailable while this
		 * prerendered page is built, as with the repo browser. */
		registered = page.url.searchParams.get('registered') === '1';
		verifyEmail = page.url.searchParams.get('verifyEmail') === '1';
		if (!session) {
			goto(resolve('/login'));
			return;
		}
		try {
			current = await getSession();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to load session';
		} finally {
			loading = false;
		}
	});

	async function handleRefresh() {
		try {
			const updated = await refreshSession();
			auth.refresh(toSession(updated));
			current = updated;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to refresh session';
		}
	}

	async function handleDownload() {
		if (!current) return;
		downloadError = '';
		downloadPending = true;
		try {
			const blob = await downloadRepo(current.did);
			const url = URL.createObjectURL(blob);
			const link = document.createElement('a');
			link.href = url;
			link.download = `${current.handle}-${new Date().toISOString().slice(0, 10)}.car`;
			document.body.appendChild(link);
			link.click();
			link.remove();
			URL.revokeObjectURL(url);
		} catch (err) {
			downloadError = err instanceof Error ? err.message : 'Failed to download your data';
		} finally {
			downloadPending = false;
		}
	}
</script>

<svelte:head>
	<title>Account — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title mb-8">Account</h1>

	{#if registered}
		<section class="alert-ok mb-8">
			<p>Your account was created.</p>
			{#if verifyEmail}
				<p class="mt-1 text-emerald-300/80">Check your inbox to confirm your email address.</p>
			{:else}
				<p class="mt-1 text-emerald-300/80">
					You can confirm your email later under Security settings.
				</p>
			{/if}
		</section>
	{/if}

	{#if loading}
		<p class="text-sm text-slate-400">Loading…</p>
	{:else if error}
		<p class="alert-error">
			{error}
		</p>
		<a href={resolve('/login')} class="link mt-4 inline-block text-sm"> Sign in again → </a>
	{:else if current}
		<section class="card mb-8">
			<h2 class="card-title mb-4">Session</h2>
			<dl class="grid gap-x-8 gap-y-4 sm:grid-cols-2">
				<div>
					<dt class="text-sm text-slate-500">Handle</dt>
					<dd class="font-mono text-sm text-slate-200">{current.handle}</dd>
				</div>
				<div>
					<dt class="text-sm text-slate-500">DID</dt>
					<dd class="font-mono text-sm break-all text-slate-200">{current.did}</dd>
				</div>
				{#if current.email}
					<div>
						<dt class="text-sm text-slate-500">Email</dt>
						<dd class="text-sm text-slate-200">
							{current.email}
							{#if current.emailConfirmed}
								<span class="ml-2 text-xs text-emerald-400">confirmed</span>
							{:else}
								<span class="ml-2 text-xs text-amber-400">unconfirmed</span>
							{/if}
						</dd>
					</div>
				{/if}
				<div>
					<dt class="text-sm text-slate-500">Status</dt>
					<dd class="text-sm">
						{#if current.active}
							<span class="text-emerald-400">Active</span>
						{:else}
							<span class="text-amber-400">{current.status ?? 'Deactivated'}</span>
						{/if}
					</dd>
				</div>
			</dl>
		</section>

		<button onclick={handleRefresh} class="btn"> Refresh tokens </button>

		<section class="card mt-8">
			<h2 class="card-title mb-1">Your data</h2>
			<p class="mb-4 text-sm text-slate-400">
				Download a full export of your repository as a CAR file — your posts, profile, and every
				other record you own, signed and portable to any other AT Protocol server.
			</p>
			<button onclick={handleDownload} disabled={downloadPending} class="btn">
				{downloadPending ? 'Preparing download…' : 'Download your data'}
			</button>
			{#if downloadError}
				<p class="alert-error mt-4">
					{downloadError}
				</p>
			{/if}
		</section>

		<section class="card mt-8">
			<h2 class="card-title mb-4">Manage</h2>
			<ul class="space-y-2 text-sm">
				<li>
					<a href={resolve('/account/app-passwords')} class="link">App passwords →</a>
				</li>
				<li>
					<a href={resolve('/account/apps')} class="link">Connected apps →</a>
				</li>
				<li>
					<a href={resolve('/account/devices')} class="link">Active devices →</a>
				</li>
				<li>
					<a href={resolve('/account/security')} class="link"
						>Security (password, email, handle) →</a
					>
				</li>
				<li>
					<a href={resolve('/account/recovery-key')} class="link">Personal recovery key →</a>
				</li>
				<li>
					<a href={resolve('/account/migrate')} class="link">Migrate to another server →</a>
				</li>
				<li>
					<a href={resolve('/account/danger-zone')} class="text-red-400 hover:text-red-300"
						>Danger zone →</a
					>
				</li>
			</ul>
		</section>
	{/if}
</main>
