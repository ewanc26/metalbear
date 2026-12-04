<script lang="ts">
	import AuthShell from './AuthShell.svelte';

	let {
		error,
		message,
		title = 'Something went wrong',
		retry
	}: {
		error?: unknown;
		message?: string;
		title?: string;
		retry?: () => void;
	} = $props();

	const displayMessage = $derived(
		message ?? (error instanceof Error ? error.message : 'An unexpected error occurred.')
	);
</script>

<AuthShell {title}>
	<div class="alert-error">
		<p>{displayMessage}</p>
	</div>
	{#if retry}
		<button onclick={retry} class="btn-primary mt-4 w-full py-2.5"> Try again </button>
	{/if}
</AuthShell>
