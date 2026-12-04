<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import {
		checkAccountStatus,
		downloadRepo,
		fetchBlob,
		getPreferences,
		importRepo,
		listBlobsPage,
		listMissingBlobs,
		putPreferences,
		uploadBlob
	} from '#lib/pds.ts';
	import type { AccountStatus } from '#lib/pds.ts';
	import { formatBytes } from '#lib/format.ts';
	import { TarWriter } from '#lib/tar.ts';
	import { requireSession, errText, saveFile, today } from '#lib/ui.ts';

	let did = $state('');
	let handle = $state('');
	let status = $state<AccountStatus | null>(null);
	let statusError = $state('');

	onMount(() => {
		const session = requireSession();
		if (!session) return;
		did = session.did;
		handle = session.handle;
		void loadStatus();
	});

	async function loadStatus() {
		statusError = '';
		try {
			status = await checkAccountStatus();
		} catch (err) {
			statusError = errText(err, 'Could not read the account status');
		}
	}

	/* ---- Export ---- */
	let carPending = $state(false);
	let carError = $state('');
	async function exportCar() {
		carPending = true;
		carError = '';
		try {
			saveFile(await downloadRepo(did), `${handle}-${today()}.car`);
		} catch (err) {
			carError = errText(err, 'Could not export your repository');
		} finally {
			carPending = false;
		}
	}

	const EXT: Record<string, string> = {
		'image/jpeg': 'jpg',
		'image/png': 'png',
		'image/gif': 'gif',
		'image/webp': 'webp',
		'image/avif': 'avif',
		'video/mp4': 'mp4',
		'video/webm': 'webm'
	};

	let media = $state<{ done: number; total: number; bytes: number } | null>(null);
	let mediaError = $state('');
	let mediaPending = $state(false);

	/* Every blob in the repo, fetched one at a time and packed into a tar
	 * named by CID, so the same files can be uploaded again to any PDS. */
	async function exportMedia() {
		mediaPending = true;
		mediaError = '';
		try {
			const cids: string[] = [];
			let cursor: string | undefined;
			do {
				const page = await listBlobsPage(did, 1000, cursor);
				cids.push(...page.cids);
				cursor = page.cids.length ? page.cursor : undefined;
			} while (cursor);
			media = { done: 0, total: cids.length, bytes: 0 };
			const tar = new TarWriter();
			for (const cid of cids) {
				const blob = await fetchBlob(did, cid);
				const ext = EXT[blob.type.split(';')[0]];
				tar.add(`blobs/${cid}${ext ? `.${ext}` : ''}`, blob);
				media = { done: media.done + 1, total: cids.length, bytes: media.bytes + blob.size };
			}
			saveFile(tar.finish(), `${handle}-media-${today()}.tar`);
		} catch (err) {
			mediaError = errText(err, 'Could not export your media');
		} finally {
			mediaPending = false;
		}
	}

	let prefsNote = $state('');
	let prefsError = $state('');
	async function exportPrefs() {
		prefsError = prefsNote = '';
		try {
			const prefs = await getPreferences();
			saveFile(
				JSON.stringify(prefs, null, 2),
				`${handle}-preferences-${today()}.json`,
				'application/json'
			);
		} catch (err) {
			prefsError = errText(err, 'Could not read your preferences');
		}
	}

	async function importPrefs(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		prefsError = prefsNote = '';
		try {
			const parsed = JSON.parse(await file.text());
			const list = Array.isArray(parsed) ? parsed : parsed?.preferences;
			if (!Array.isArray(list)) throw new Error('That file has no "preferences" list');
			await putPreferences(list);
			prefsNote = `Restored ${list.length} preference${list.length === 1 ? '' : 's'}.`;
		} catch (err) {
			prefsError = errText(err, 'Could not restore those preferences');
		}
	}

	/* ---- Import ---- */
	let importNote = $state('');
	let importError = $state('');
	let importPending = $state(false);
	async function importCar(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;
		if (
			!confirm(
				`Import ${file.name} (${formatBytes(file.size)})? Its records replace what this repository holds now.`
			)
		)
			return;
		importPending = true;
		importError = importNote = '';
		try {
			await importRepo(file);
			importNote = 'Repository imported.';
			await loadStatus();
			await findMissing();
		} catch (err) {
			importError = errText(err, 'The import was refused');
		} finally {
			importPending = false;
		}
	}

	let missing = $state<{ cid: string; recordUri: string }[] | null>(null);
	let missingError = $state('');
	async function findMissing() {
		missingError = '';
		try {
			const all: { cid: string; recordUri: string }[] = [];
			let cursor: string | undefined;
			do {
				const page = await listMissingBlobs(cursor);
				all.push(...page.blobs);
				cursor = page.blobs.length ? page.cursor : undefined;
			} while (cursor);
			missing = all;
		} catch (err) {
			missingError = errText(err, 'Could not list missing blobs');
		}
	}

	let upload = $state<{ done: number; total: number; failed: number } | null>(null);
	async function uploadFiles(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const files = [...(input.files ?? [])];
		input.value = '';
		if (!files.length) return;
		upload = { done: 0, total: files.length, failed: 0 };
		for (const file of files) {
			try {
				await uploadBlob(file);
				upload = { ...upload, done: upload.done + 1 };
			} catch {
				upload = { ...upload, done: upload.done + 1, failed: upload.failed + 1 };
			}
		}
		await loadStatus();
		await findMissing();
	}
</script>

<svelte:head>
	<title>Your data — MetalBear</title>
</svelte:head>

<main class="page">
	<h1 class="page-title">Your data</h1>
	<p class="page-lede">
		Everything you post lives in your repository on this server. Take a copy whenever you like, or
		bring one in from another server.
	</p>

	<section class="card">
		<div class="mb-4 flex items-center justify-between gap-4">
			<h2 class="card-title">Repository status</h2>
			<button class="link text-sm" onclick={loadStatus}>Refresh</button>
		</div>
		{#if status}
			<dl class="grid grid-cols-2 gap-4 sm:grid-cols-4">
				{#each [['Records', status.indexedRecords], ['Blocks', status.repoBlocks], ['Blobs', `${status.importedBlobs} / ${status.expectedBlobs}`], ['Private values', status.privateStateValues]] as [label, value] (label)}
					<div>
						<dt class="text-xs text-slate-500">{label}</dt>
						<dd class="text-lg font-semibold text-white tabular-nums">{value}</dd>
					</div>
				{/each}
			</dl>
			<p class="mt-4 text-xs text-slate-500">
				{status.activated ? 'Active' : 'Not activated'} · DID {status.validDid
					? 'points here'
					: 'does not point here yet'}
				{#if status.repoRev}· revision <span class="font-mono">{status.repoRev}</span>{/if}
			</p>
			{#if status.importedBlobs < status.expectedBlobs}
				<p class="alert-warn mt-4">
					{status.expectedBlobs - status.importedBlobs} blob(s) referenced by your records are not on
					this server yet. Upload them under "Bring data in" below.
				</p>
			{/if}
		{:else if statusError}
			<p class="alert-error">{statusError}</p>
		{:else}
			<p class="text-sm text-slate-400">Loading…</p>
		{/if}
	</section>

	<section class="card">
		<h2 class="card-title mb-4">Take a copy</h2>
		<div class="divide-y divide-slate-800">
			<div class="list-row flex-wrap">
				<div class="max-w-md">
					<p class="text-sm text-slate-200">Repository (CAR)</p>
					<p class="text-xs text-slate-500">
						Every record you own, signed and importable by any AT Protocol server.
					</p>
				</div>
				<button class="btn" onclick={exportCar} disabled={carPending}>
					{carPending ? 'Preparing…' : 'Download'}
				</button>
			</div>
			<div class="list-row flex-wrap">
				<div class="max-w-md">
					<p class="text-sm text-slate-200">Media (tar)</p>
					<p class="text-xs text-slate-500">
						Images and videos, one file per blob, named by CID.
						{#if media}
							{media.done} of {media.total} · {formatBytes(media.bytes)}
						{/if}
					</p>
				</div>
				<button class="btn" onclick={exportMedia} disabled={mediaPending}>
					{mediaPending ? 'Packing…' : 'Download'}
				</button>
			</div>
			<div class="list-row flex-wrap">
				<div class="max-w-md">
					<p class="text-sm text-slate-200">App preferences (JSON)</p>
					<p class="text-xs text-slate-500">
						Feeds, muted words, content filters and other app settings this server keeps for you.
					</p>
				</div>
				<div class="flex gap-2">
					<button class="btn" onclick={exportPrefs}>Download</button>
					<label class="btn cursor-pointer">
						Restore…
						<input
							type="file"
							accept="application/json,.json"
							class="sr-only"
							onchange={importPrefs}
						/>
					</label>
				</div>
			</div>
		</div>
		{#if carError}<p class="alert-error mt-4">{carError}</p>{/if}
		{#if mediaError}<p class="alert-error mt-4">{mediaError}</p>{/if}
		{#if prefsError}<p class="alert-error mt-4">{prefsError}</p>{/if}
		{#if prefsNote}<p class="alert-ok mt-4">{prefsNote}</p>{/if}
		<p class="mt-4 text-xs text-slate-500">
			Browse individual records in the <a
				class="link"
				href={resolve(`/repo?did=${encodeURIComponent(did)}`)}>repo browser</a
			>.
		</p>
	</section>

	<section class="card">
		<h2 class="card-title mb-1">Bring data in</h2>
		<p class="mb-4 text-sm text-slate-400">
			For moving here from another server: import the repository first, then upload the media it
			refers to.
		</p>
		<div class="flex flex-wrap gap-3">
			<label class="btn cursor-pointer" aria-disabled={importPending}>
				{importPending ? 'Importing…' : 'Import a CAR file…'}
				<input
					type="file"
					accept=".car,application/vnd.ipld.car"
					class="sr-only"
					disabled={importPending}
					onchange={importCar}
				/>
			</label>
			<label class="btn cursor-pointer">
				Upload media files…
				<input type="file" multiple class="sr-only" onchange={uploadFiles} />
			</label>
			<button class="btn" onclick={findMissing}>List missing blobs</button>
		</div>
		{#if upload}
			<p class="mt-4 text-sm text-slate-400">
				Uploaded {upload.done - upload.failed} of {upload.total}{upload.failed
					? `, ${upload.failed} refused`
					: ''}.
			</p>
		{/if}
		{#if importNote}<p class="alert-ok mt-4">{importNote}</p>{/if}
		{#if importError}<p class="alert-error mt-4">{importError}</p>{/if}
		{#if missingError}<p class="alert-error mt-4">{missingError}</p>{/if}
		{#if missing}
			{#if missing.length}
				<ul class="code-box mt-4 max-h-64 space-y-1 overflow-y-auto">
					{#each missing as m (m.cid + m.recordUri)}
						<li>{m.cid} <span class="text-slate-500">← {m.recordUri}</span></li>
					{/each}
				</ul>
			{:else}
				<p class="alert-ok mt-4">No blobs are missing.</p>
			{/if}
		{/if}
	</section>
</main>
