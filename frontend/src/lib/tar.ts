/*
 * A minimal ustar writer for the media export: regular files only, names up
 * to 100 bytes. The parts stay separate Blobs, so the browser can keep a large
 * export on disk rather than copying it into one buffer.
 */

const enc = new TextEncoder();

function field(header: Uint8Array, offset: number, length: number, value: string) {
	header.set(enc.encode(value).subarray(0, length), offset);
}

function octal(value: number, length: number): string {
	return value.toString(8).padStart(length - 1, '0') + '\0';
}

function header(name: string, size: number, mtime: number): Uint8Array {
	const h = new Uint8Array(512);
	field(h, 0, 100, name);
	field(h, 100, 8, '0000644\0');
	field(h, 108, 8, '0000000\0');
	field(h, 116, 8, '0000000\0');
	field(h, 124, 12, octal(size, 12));
	field(h, 136, 12, octal(mtime, 12));
	field(h, 148, 8, '        ');
	field(h, 156, 1, '0');
	field(h, 257, 8, 'ustar\x0000');
	let sum = 0;
	for (const b of h) sum += b;
	field(h, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
	return h;
}

export class TarWriter {
	private parts: BlobPart[] = [];
	private readonly mtime = Math.floor(Date.now() / 1000);

	add(name: string, data: Blob | string) {
		const blob = typeof data === 'string' ? new Blob([data]) : data;
		this.parts.push(header(name, blob.size, this.mtime) as BlobPart, blob);
		const pad = (512 - (blob.size % 512)) % 512;
		if (pad) this.parts.push(new Uint8Array(pad) as BlobPart);
	}

	finish(): Blob {
		return new Blob([...this.parts, new Uint8Array(1024) as BlobPart], {
			type: 'application/x-tar'
		});
	}
}
