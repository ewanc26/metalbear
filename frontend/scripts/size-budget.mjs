// Fails when the gzipped client output (JS and CSS) grows past the budget.
// Run after `npm run build`. The budget is set just above the current size,
// so any real growth needs a deliberate change to this number.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

const BUDGET_BYTES = 128_000;
const root = '.svelte-kit/output/client';

function* walk(dir) {
	for (const name of readdirSync(dir)) {
		const path = join(dir, name);
		if (statSync(path).isDirectory()) yield* walk(path);
		else if (/\.(js|css)$/.test(name)) yield path;
	}
}

let total = 0;
for (const file of walk(root)) {
	total += gzipSync(readFileSync(file), { level: 9 }).length;
}

const kb = (n) => `${(n / 1024).toFixed(1)} KB`;
console.log(`client JS+CSS gzipped: ${kb(total)} (budget ${kb(BUDGET_BYTES)})`);
if (total > BUDGET_BYTES) {
	console.error('size budget exceeded');
	process.exit(1);
}
