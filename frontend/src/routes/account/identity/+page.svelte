<script lang="ts">
	import { onMount } from 'svelte';
	import { auth } from '#lib/stores/auth.ts';
	import {
		describeServer,
		getSession,
		refreshIdentity,
		resolveHandle,
		toSession,
		updateHandle
	} from '#lib/pds.ts';
	import type { SessionResponse } from '#lib/pds.ts';
	import { requireSession, errText, copyText } from '#lib/ui.ts';

	let current = $state<SessionResponse | null>(null);
	let loadError = $state('');
	let domains = $state<string[]>([]);

	/* Whether the handle the server has on file resolves back to this DID
	 * through DNS or the well-known file: the same check every AppView makes. */
	let verified = $state<'checking' | 'yes' | 'no' | 'error'>('checking');

	onMount(async () => {
		if (!requireSession()) return;
		try {
			const [session, server] = await Promise.all([getSession(), describeServer()]);
			current = session;
			domains = server.availableUserDomains ?? [];
			suffix = domains[0] ?? '';
			void verify(session.handle, session.did);
		} catch (err) {
			loadError = errText(err, 'Could not load your identity');
		}
	});

	async function verify(handle: string, did: string) {
		verified = 'checking';
		try {
			verified = (await resolveHandle(handle)) === did ? 'yes' : 'no';
		} catch {
			verified = 'error';
		}
	}

	const doc = $derived((current?.didDoc ?? null) as Record<string, unknown> | null);
	const pdsEndpoint = $derived(
		(
			(doc?.service as { id?: string; serviceEndpoint?: string }[] | undefined)?.find((s) =>
				s.id?.endsWith('#atproto_pds')
			) ?? null
		)?.serviceEndpoint ?? ''
	);
	const aka = $derived((doc?.alsoKnownAs as string[] | undefined) ?? []);

	/* ---- Changing the handle ---- */
	let mode = $state<'hosted' | 'custom'>('hosted');
	let name = $state('');
	let suffix = $state('');
	let customDomain = $state('');
	let pending = $state(false);
	let error = $state('');
	let done = $state('');
	let precheck = $state<'' | 'ok' | 'wrong' | 'missing'>('');

	const target = $derived(
		mode === 'hosted'
			? name.trim().toLowerCase() + suffix
			: customDomain.trim().toLowerCase().replace(/\.$/, '')
	);

	async function checkCustom() {
		if (!current) return;
		precheck = '';
		try {
			precheck = (await resolveHandle(target)) === current.did ? 'ok' : 'wrong';
		} catch {
			precheck = 'missing';
		}
	}

	async function change(e: Event) {
		e.preventDefault();
		error = '';
		done = '';
		pending = true;
		try {
			await updateHandle(target);
			current = await getSession();
			auth.refresh(toSession(current));
			done = `Your handle is now @${current.handle}.`;
			name = customDomain = '';
			precheck = '';
			void verify(current.handle, current.did);
		} catch (err) {
			error = errText(err, 'Could not change your handle');
		} finally {
			pending = false;
		}
	}

	let refreshing = $state(false);
	let refreshNote = $state('');
	async function refresh() {
		if (!current) return;
		refreshing = true;
		refreshNote = '';
		try {
			const info = await refreshIdentity(current.did);
			refreshNote = `Re-resolved: @${info.handle}`;
			void verify(current.handle, current.did);
		} catch (err) {
			refreshNote = errText(err, 'The server could not re-resolve your identity');
		} finally {
			refreshing = false;
		}
	}

	let copied = $state('');
	async function copy(label: string, text: string) {
		if (await copyText(text)) {
			copied = label;
			setTimeout(() => (copied = ''), 2000);
		}
	}
</script>

<svelte:head>
	<title>Handle & identity — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title">Handle & identity</h1>
	<p class="page-lede">
		Your DID is your permanent identity; your handle is the readable name that points at it. You can
		change the handle at any time without losing followers or posts.
	</p>

	{#if loadError}
		<p class="alert-error">{loadError}</p>
	{:else if !current}
		<p class="text-sm text-slate-400">Loading…</p>
	{:else}
		<section class="card">
			<dl class="grid gap-x-8 gap-y-4 sm:grid-cols-2">
				<div>
					<dt class="text-sm text-slate-500">Handle</dt>
					<dd class="flex flex-wrap items-center gap-2 font-mono text-sm text-slate-200">
						@{current.handle}
						{#if verified === 'yes'}
							<span class="badge border-emerald-600/60 font-sans text-emerald-400">verified</span>
						{:else if verified === 'no'}
							<span class="badge border-amber-500/60 font-sans text-amber-400">
								points elsewhere
							</span>
						{:else if verified === 'error'}
							<span class="badge border-amber-500/60 font-sans text-amber-400">not resolving</span>
						{:else}
							<span class="badge font-sans">checking…</span>
						{/if}
					</dd>
				</div>
				<div>
					<dt class="text-sm text-slate-500">DID</dt>
					<dd class="flex items-start gap-2 font-mono text-sm break-all text-slate-200">
						{current.did}
						<button
							class="link shrink-0 font-sans text-xs"
							onclick={() => copy('did', current!.did)}
						>
							{copied === 'did' ? 'copied' : 'copy'}
						</button>
					</dd>
				</div>
				{#if pdsEndpoint}
					<div>
						<dt class="text-sm text-slate-500">Hosted on</dt>
						<dd class="font-mono text-sm break-all text-slate-200">{pdsEndpoint}</dd>
					</div>
				{/if}
				{#if aka.length}
					<div>
						<dt class="text-sm text-slate-500">Also known as</dt>
						<dd class="font-mono text-sm break-all text-slate-200">{aka.join(', ')}</dd>
					</div>
				{/if}
			</dl>
			{#if verified === 'no' || verified === 'error'}
				<p class="alert-warn mt-4">
					Your handle does not resolve back to your DID right now, so apps may show it as invalid.
					If it is a custom domain, check its DNS record or well-known file below, then refresh.
				</p>
			{/if}
			<div class="mt-5 flex flex-wrap items-center gap-3">
				<button class="btn" onclick={refresh} disabled={refreshing}>
					{refreshing ? 'Refreshing…' : 'Refresh identity'}
				</button>
				{#if refreshNote}<span class="text-sm text-slate-400">{refreshNote}</span>{/if}
			</div>
		</section>

		<section class="card">
			<h2 class="card-title mb-4">Change handle</h2>
			<div class="mb-4 inline-flex rounded-lg border border-slate-700 p-0.5 text-sm" role="tablist">
				{#each [['hosted', 'On this server'], ['custom', 'Your own domain']] as [value, label] (value)}
					<button
						role="tab"
						aria-selected={mode === value}
						class="rounded-md px-3 py-1.5 text-slate-400 aria-selected:bg-slate-800 aria-selected:text-white"
						onclick={() => {
							mode = value as 'hosted' | 'custom';
							error = done = '';
						}}
					>
						{label}
					</button>
				{/each}
			</div>

			<form onsubmit={change} class="flex flex-col gap-4">
				{#if mode === 'hosted'}
					<div class="flex flex-col gap-2 sm:flex-row">
						<input
							bind:value={name}
							placeholder="alice"
							required
							autocapitalize="off"
							spellcheck="false"
							class="input flex-1"
						/>
						{#if domains.length > 1}
							<select bind:value={suffix} class="input">
								{#each domains as d (d)}<option value={d}>{d}</option>{/each}
							</select>
						{:else}
							<span class="self-center font-mono text-sm text-slate-400">{suffix}</span>
						{/if}
					</div>
				{:else}
					<input
						bind:value={customDomain}
						oninput={() => (precheck = '')}
						placeholder="alice.example.com"
						required
						autocapitalize="off"
						spellcheck="false"
						class="input"
					/>
					<div class="rounded-lg border border-slate-800 p-4 text-sm text-slate-400">
						<p class="mb-3">Prove you own the domain with either of these, then check it:</p>
						<p class="mb-1 text-xs tracking-widest text-slate-500 uppercase">DNS TXT record</p>
						<dl class="code-box mb-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
							<dt class="text-slate-500">Name</dt>
							<dd>_atproto.{target || 'your.domain'}</dd>
							<dt class="text-slate-500">Value</dt>
							<dd>did={current.did}</dd>
						</dl>
						<p class="mb-1 text-xs tracking-widest text-slate-500 uppercase">Or an HTTPS file</p>
						<dl class="code-box grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
							<dt class="text-slate-500">URL</dt>
							<dd>https://{target || 'your.domain'}/.well-known/atproto-did</dd>
							<dt class="text-slate-500">Body</dt>
							<dd>{current.did}</dd>
						</dl>
						<div class="mt-4 flex flex-wrap items-center gap-3">
							<button type="button" class="btn" onclick={checkCustom} disabled={!target}>
								Check domain
							</button>
							{#if precheck === 'ok'}
								<span class="text-emerald-400">Resolves to your DID. Ready.</span>
							{:else if precheck === 'wrong'}
								<span class="text-amber-400">Resolves, but to a different DID.</span>
							{:else if precheck === 'missing'}
								<span class="text-amber-400">
									Not found yet. DNS changes can take a few minutes.
								</span>
							{/if}
						</div>
					</div>
				{/if}
				<div>
					<button class="btn-primary" disabled={pending || !target}>
						{pending ? 'Changing…' : `Change to @${target || '…'}`}
					</button>
				</div>
			</form>
			{#if done}<p class="alert-ok mt-4">{done}</p>{/if}
			{#if error}<p class="alert-error mt-4">{error}</p>{/if}
		</section>

		{#if doc}
			<section class="card">
				<details>
					<summary class="card-title cursor-pointer">DID document</summary>
					<pre class="code-box mt-4 overflow-x-auto whitespace-pre">{JSON.stringify(
							doc,
							null,
							2
						)}</pre>
				</details>
			</section>
		{/if}
	{/if}
</main>
