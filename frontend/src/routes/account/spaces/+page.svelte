<script lang="ts">
	import { onMount } from 'svelte';
	import {
		listSpaces,
		createSpace,
		deleteSpace,
		listSpaceRecords,
		putSpaceRecord,
		createSpaceRecord,
		deleteSpaceRecord
	} from '#lib/pds.ts';
	import type { SpaceView, SpaceRecord } from '#lib/pds.ts';
	import { requireSession, errText } from '#lib/ui.ts';

	let did = $state('');
	let spaces = $state<SpaceView[] | null>(null);
	let error = $state('');

	onMount(async () => {
		const session = requireSession();
		if (!session) return;
		did = session.did;
		await load();
	});

	async function load() {
		error = '';
		try {
			spaces = await listSpaces();
		} catch (err) {
			error = errText(err, 'Could not list your spaces');
			spaces = [];
		}
	}

	/* A space reference ends in <type>/<key>; record URIs end in
	 * <collection>/<rkey>. Showing those parts reads better than the raw
	 * string, which stays available on hover. */
	function tail(ref: string): [string, string] {
		const parts = ref.split('/').filter(Boolean);
		return [parts.at(-2) ?? ref, parts.at(-1) ?? ''];
	}

	/* ---- Creating a space ---- */
	let newType = $state('');
	let newKey = $state('');
	let creating = $state(false);
	async function create(e: Event) {
		e.preventDefault();
		creating = true;
		error = '';
		try {
			const { space } = await createSpace(newType.trim(), newKey.trim());
			newType = newKey = '';
			await load();
			await open(space);
		} catch (err) {
			error = errText(err, 'Could not create the space');
		} finally {
			creating = false;
		}
	}

	/* ---- One space ---- */
	let selected = $state<string | null>(null);
	let records = $state<SpaceRecord[]>([]);
	let cursor = $state<string | undefined>(undefined);
	let recordsError = $state('');

	async function open(space: string) {
		selected = space;
		records = [];
		cursor = undefined;
		editing = null;
		await more();
	}

	async function more() {
		if (!selected) return;
		recordsError = '';
		try {
			const page = await listSpaceRecords(selected, did, cursor);
			records = [...records, ...page.records];
			cursor = page.records.length ? page.cursor : undefined;
		} catch (err) {
			recordsError = errText(err, 'Could not list the records');
		}
	}

	async function remove(space: string) {
		if (!confirm('Delete this space and every record in it? This cannot be undone.')) return;
		error = '';
		try {
			await deleteSpace(space);
			if (selected === space) selected = null;
			await load();
		} catch (err) {
			error = errText(err, 'Could not delete the space');
		}
	}

	/* ---- Editing a record ---- */
	let editing = $state<{ collection: string; rkey: string; json: string; isNew: boolean } | null>(
		null
	);
	let saving = $state(false);
	let editError = $state('');

	function edit(r: SpaceRecord) {
		const [collection, rkey] = tail(r.uri);
		editing = { collection, rkey, json: JSON.stringify(r.value ?? {}, null, 2), isNew: false };
		editError = '';
	}

	function startNew() {
		editing = { collection: '', rkey: '', json: '{\n  \n}', isNew: true };
		editError = '';
	}

	async function save(e: Event) {
		e.preventDefault();
		if (!editing || !selected) return;
		saving = true;
		editError = '';
		try {
			const value = JSON.parse(editing.json);
			if (typeof value !== 'object' || value === null || Array.isArray(value))
				throw new Error('A record must be a JSON object');
			value.$type ??= editing.collection;
			if (editing.isNew && !editing.rkey)
				await createSpaceRecord(selected, did, editing.collection, value);
			else await putSpaceRecord(selected, did, editing.collection, editing.rkey, value);
			const space = selected;
			editing = null;
			await open(space);
		} catch (err) {
			editError = errText(err, 'Could not save the record');
		} finally {
			saving = false;
		}
	}

	async function removeRecord(r: SpaceRecord) {
		if (!selected) return;
		const [collection, rkey] = tail(r.uri);
		if (!confirm(`Delete ${collection}/${rkey}?`)) return;
		try {
			await deleteSpaceRecord(selected, did, collection, rkey);
			records = records.filter((x) => x.uri !== r.uri);
		} catch (err) {
			recordsError = errText(err, 'Could not delete the record');
		}
	}
</script>

<svelte:head>
	<title>Spaces — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title">Spaces</h1>
	<p class="page-lede">
		Spaces hold records that are not public: they are never published to the network, and only you
		and the apps you grant <code class="text-slate-300">space:</code> permission can read them. It is
		access control, not encryption, so this server's operator can still see them. Spaces are experimental.
	</p>

	{#if error}<p class="alert-error mb-6">{error}</p>{/if}

	<section class="card">
		<h2 class="card-title mb-4">Your spaces</h2>
		{#if spaces === null}
			<p class="text-sm text-slate-400">Loading…</p>
		{:else if spaces.length === 0}
			<p class="text-sm text-slate-500">
				No spaces yet. Apps usually create their own; you can also make one here.
			</p>
		{:else}
			<ul class="divide-y divide-slate-800">
				{#each spaces as s (s.space)}
					{@const [type, key] = tail(s.space)}
					<li class="list-row">
						<button
							class="min-w-0 text-left"
							title={s.space}
							onclick={() => open(s.space)}
							aria-pressed={selected === s.space}
						>
							<p class="truncate font-mono text-sm text-slate-200">{type}</p>
							<p class="truncate font-mono text-xs text-slate-500">{key}</p>
						</button>
						<div class="flex shrink-0 gap-2">
							<button class="btn px-3 py-1.5" onclick={() => open(s.space)}>Open</button>
							<button class="btn-danger px-3 py-1.5" onclick={() => remove(s.space)}>Delete</button>
						</div>
					</li>
				{/each}
			</ul>
		{/if}

		<form
			onsubmit={create}
			class="mt-5 flex flex-col gap-2 border-t border-slate-800 pt-5 sm:flex-row"
		>
			<input
				bind:value={newType}
				placeholder="Space type, e.g. com.example.notes"
				required
				spellcheck="false"
				class="input flex-1 font-mono"
			/>
			<input
				bind:value={newKey}
				placeholder="Key (optional)"
				spellcheck="false"
				class="input font-mono sm:w-40"
			/>
			<button class="btn-primary" disabled={creating || !newType}>
				{creating ? 'Creating…' : 'Create space'}
			</button>
		</form>
	</section>

	{#if selected}
		{@const [type, key] = tail(selected)}
		<section class="card">
			<div class="mb-4 flex items-start justify-between gap-4">
				<div class="min-w-0">
					<h2 class="card-title">Records</h2>
					<p class="truncate font-mono text-xs text-slate-500" title={selected}>{type}/{key}</p>
				</div>
				<button class="btn-primary shrink-0 px-3 py-1.5" onclick={startNew}>New record</button>
			</div>

			{#if editing}
				<form onsubmit={save} class="mb-5 rounded-lg border border-slate-700 p-4">
					<div class="mb-3 flex flex-col gap-2 sm:flex-row">
						<input
							bind:value={editing.collection}
							placeholder="Collection NSID"
							required
							readonly={!editing.isNew}
							class="input flex-1 font-mono"
						/>
						<input
							bind:value={editing.rkey}
							placeholder={editing.isNew ? 'Record key (optional)' : ''}
							readonly={!editing.isNew}
							class="input font-mono sm:w-48"
						/>
					</div>
					<textarea
						bind:value={editing.json}
						rows="10"
						spellcheck="false"
						class="input w-full font-mono text-xs"></textarea>
					<p class="mt-1 text-xs text-slate-500">$type defaults to the collection if left out.</p>
					{#if editError}<p class="alert-error mt-3">{editError}</p>{/if}
					<div class="mt-3 flex gap-2">
						<button class="btn-primary" disabled={saving || !editing.collection}>
							{saving ? 'Saving…' : 'Save'}
						</button>
						<button type="button" class="btn" onclick={() => (editing = null)}>Cancel</button>
					</div>
				</form>
			{/if}

			{#if records.length}
				<ul class="divide-y divide-slate-800">
					{#each records as r (r.uri)}
						{@const [collection, rkey] = tail(r.uri)}
						<li class="py-3">
							<div class="flex items-center justify-between gap-4">
								<p class="min-w-0 truncate font-mono text-sm text-slate-200" title={r.uri}>
									{collection}<span class="text-slate-500">/{rkey}</span>
								</p>
								<div class="flex shrink-0 gap-3 text-sm">
									<button class="link" onclick={() => edit(r)}>Edit</button>
									<button class="text-red-400 hover:text-red-300" onclick={() => removeRecord(r)}>
										Delete
									</button>
								</div>
							</div>
							<pre class="code-box mt-2 max-h-40 overflow-auto whitespace-pre">{JSON.stringify(
									r.value,
									null,
									2
								)}</pre>
						</li>
					{/each}
				</ul>
				{#if cursor}<button class="btn mt-4" onclick={more}>Load more</button>{/if}
			{:else if !recordsError}
				<p class="text-sm text-slate-500">This space is empty.</p>
			{/if}
			{#if recordsError}<p class="alert-error mt-4">{recordsError}</p>{/if}
		</section>
	{/if}
</main>
