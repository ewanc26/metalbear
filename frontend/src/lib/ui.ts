/*
 * Small helpers the account pages share. Kept dependency-free: everything
 * here is a few lines of browser API.
 */

import { goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { auth } from './stores/auth';
import type { Session } from './stores/auth';

/** The signed-in session, or null after sending the browser to /login with a
 * way back to the page it came from. */
export function requireSession(): Session | null {
	let session: Session | null = null;
	auth.subscribe((s) => (session = s))();
	if (!session) {
		const back = window.location.pathname + window.location.search;
		void goto(resolve(`/login?redirect=${encodeURIComponent(back)}`));
	}
	return session;
}

export function errText(err: unknown, fallback: string): string {
	return err instanceof Error && err.message ? err.message : fallback;
}

export async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		return true;
	} catch {
		return false;
	}
}

/** Save a Blob through a temporary link, which works for every file type
 * without a download library. */
export function saveFile(data: Blob | string, name: string, type = 'text/plain'): void {
	const blob = typeof data === 'string' ? new Blob([data], { type }) : data;
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = name;
	document.body.appendChild(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function today(): string {
	return new Date().toISOString().slice(0, 10);
}
