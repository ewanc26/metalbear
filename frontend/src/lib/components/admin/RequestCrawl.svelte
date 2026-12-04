<script lang="ts">
	import { onMount } from 'svelte';
	import { requestCrawl, requestCrawlHost } from '#lib/pds.ts';

	let hostname = $state('');
	let relayHosts = $state('');
	let pending = $state(false);
	let error = $state('');
	let notice = $state('');

	onMount(() => {
		hostname = window.location.host;
	});

	async function handleSubmit(e: Event) {
		e.preventDefault();
		error = '';
		notice = '';
		const own = hostname.trim() || window.location.host;
		const hosts = relayHosts
			.split(',')
			.map((host) => host.trim())
			.filter(Boolean);
		pending = true;
		try {
			if (hosts.length === 0) {
				await requestCrawl(own);
				notice = `Asked ${own} to request a crawl from its configured relays.`;
			} else {
				for (const host of hosts) await requestCrawlHost(host, own);
				notice = `Requested a crawl from ${hosts.length} relay${hosts.length === 1 ? '' : 's'} for ${own}.`;
			}
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to request a crawl';
		} finally {
			pending = false;
		}
	}
</script>

<form onsubmit={handleSubmit} class="flex flex-col gap-4">
	<p class="text-xs text-slate-500">
		Leave relay hosts blank to use this server's configured crawlers. Naming hosts mirrors the admin
		CLI's direct requests; a relay must allow browser requests from this origin.
	</p>
	<div class="flex flex-wrap items-end gap-3">
		<label class="min-w-56 flex-1 flex-col gap-1 text-xs text-slate-500">
			Hostname to be crawled
			<input
				type="text"
				bind:value={hostname}
				placeholder="your.pds.example"
				required
				class="input px-3 py-2"
			/>
		</label>
		<label class="min-w-64 flex-1 flex-col gap-1 text-xs text-slate-500">
			Relay hosts (optional, comma-separated)
			<input
				type="text"
				bind:value={relayHosts}
				placeholder="bsky.network, relay.example"
				class="input px-3 py-2"
			/>
		</label>
		<button type="submit" disabled={pending} class="btn">
			{pending ? 'Requesting…' : 'Request crawl'}
		</button>
	</div>

	{#if error}
		<p class="alert-error">
			{error}
		</p>
	{/if}

	{#if notice}
		<p class="alert-ok">
			{notice}
		</p>
	{/if}
</form>
