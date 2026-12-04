<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { auth } from '#lib/stores/auth.ts';

	let { children } = $props();

	let signedIn = $state(false);
	auth.subscribe((s) => (signedIn = !!s));

	/* One list drives both the sidebar and the mobile picker, so a new page
	 * only has to be added here to be reachable from every account page. */
	const groups = [
		{
			label: 'Account',
			items: [
				{ href: '/account', label: 'Overview' },
				{ href: '/account/identity', label: 'Handle & identity' },
				{ href: '/account/data', label: 'Your data' }
			]
		},
		{
			label: 'Sign-in & security',
			items: [
				{ href: '/account/security', label: 'Password, email & passkeys' },
				{ href: '/account/two-factor', label: 'Two-factor login' },
				{ href: '/account/app-passwords', label: 'App passwords' },
				{ href: '/account/apps', label: 'Connected apps' },
				{ href: '/account/devices', label: 'Signed-in browsers' }
			]
		},
		{
			label: 'Private data',
			items: [{ href: '/account/spaces', label: 'Spaces' }]
		},
		{
			label: 'Moving & recovery',
			items: [
				{ href: '/account/recovery-key', label: 'Recovery key' },
				{ href: '/account/migrate', label: 'Migrate away' },
				{ href: '/account/danger-zone', label: 'Deactivate or delete' }
			]
		}
	] as const;

	type Href = (typeof groups)[number]['items'][number]['href'];

	const pathname = $derived(page.url.pathname.replace(/\/$/, '') || '/');
</script>

{#if signedIn}
	<div class="mx-auto flex w-full max-w-6xl flex-col gap-2 px-5 pt-6 sm:px-6 lg:flex-row lg:gap-8">
		<nav aria-label="Account sections" class="shrink-0 lg:w-56 lg:pt-6">
			<label class="lg:hidden">
				<span class="sr-only">Account section</span>
				<select
					class="input w-full"
					value={pathname}
					onchange={(e) => goto(resolve(e.currentTarget.value as Href))}
				>
					{#each groups as group (group.label)}
						<optgroup label={group.label}>
							{#each group.items as item (item.href)}
								<option value={item.href}>{item.label}</option>
							{/each}
						</optgroup>
					{/each}
				</select>
			</label>
			<div class="hidden lg:block">
				{#each groups as group (group.label)}
					<p
						class="mt-5 mb-1.5 px-3 text-xs font-semibold tracking-widest text-slate-600 uppercase"
					>
						{group.label}
					</p>
					<ul>
						{#each group.items as item (item.href)}
							<li>
								<a
									href={resolve(item.href)}
									aria-current={pathname === item.href ? 'page' : undefined}
									class="block rounded-md px-3 py-1.5 text-sm text-slate-400 hover:bg-slate-800/60 hover:text-white aria-[current=page]:bg-slate-800 aria-[current=page]:text-white"
								>
									{item.label}
								</a>
							</li>
						{/each}
					</ul>
				{/each}
			</div>
		</nav>
		<div class="min-w-0 flex-1 [&>main]:mx-0 [&>main]:px-0 [&>main]:pt-6">
			{@render children()}
		</div>
	</div>
{:else}
	{@render children()}
{/if}
