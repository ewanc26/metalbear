<script lang="ts">
	import { resolve } from '$app/paths';
	import { auth } from '#lib/stores/auth.ts';
	import { listGrants, revokeGrant } from '#lib/pds.ts';
	import type { GrantInfo } from '#lib/pds.ts';
	import { humanizeScopes } from '#lib/oauthScopes.ts';
	import { formatDate } from '#lib/format.ts';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';

	let session = $state<import('#lib/stores/auth.ts').Session | null>(null);
	let grants = $state<GrantInfo[]>([]);
	let error = $state('');
	let loading = $state(true);
	let revokingId = $state<string | null>(null);

	auth.subscribe((s) => (session = s));

	onMount(async () => {
		if (!session) {
			goto(resolve('/login'));
			return;
		}
		await loadGrants();
	});

	async function loadGrants() {
		loading = true;
		error = '';
		try {
			grants = await listGrants();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to load connected apps';
		} finally {
			loading = false;
		}
	}

	async function handleRevoke(clientId: string) {
		revokingId = clientId;
		try {
			await revokeGrant(clientId);
			grants = await listGrants();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to disconnect app';
		} finally {
			revokingId = null;
		}
	}

	function formatExpiry(expiresAt: number): string {
		return formatDate(expiresAt);
	}
</script>

<svelte:head>
	<title>Connected apps — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title">Connected apps</h1>
	<p class="page-lede">
		Applications you've authorized via OAuth to access your account. Disconnecting an app ends its
		access immediately, rather than waiting for its current token to expire.
	</p>

	<section class="card">
		{#if loading}
			<p class="text-sm text-slate-400">Loading…</p>
		{:else if error}
			<p class="alert-error">
				{error}
			</p>
		{:else if grants.length === 0}
			<p class="text-sm text-slate-500">No connected apps.</p>
		{:else}
			<ul class="divide-y divide-slate-800">
				{#each grants as grant (grant.clientId)}
					<li class="list-row">
						<div>
							<span class="text-sm break-all text-slate-200">{grant.clientId}</span>
							<div class="mt-1 flex flex-wrap gap-1.5">
								{#each humanizeScopes(grant.scope) as permission (permission)}
									<span
										class="rounded-full border border-slate-700 bg-slate-950/50 px-2 py-0.5 text-xs text-slate-400"
									>
										{permission}
									</span>
								{/each}
							</div>
							<div class="mt-1.5 text-xs text-slate-500">
								Expires {formatExpiry(grant.expiresAt)}
							</div>
						</div>
						<button
							onclick={() => handleRevoke(grant.clientId)}
							disabled={revokingId === grant.clientId}
							class="shrink-0 text-sm text-red-400 hover:text-red-300 disabled:opacity-50"
						>
							{revokingId === grant.clientId ? 'Disconnecting…' : 'Disconnect'}
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</section>

	<p class="mt-8 text-center text-sm text-slate-500">
		<a href={resolve('/account')} class="link">← Account settings</a>
	</p>
</main>
