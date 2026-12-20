import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { constants, cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';

const project = resolve(import.meta.dirname, '..');
const site = 'https://freja.foundation2.dev';

async function buildSitemap(root) {
	execFileSync(process.execPath, [
		join(root, 'node_modules/astro/bin/astro.mjs'), 'build', '--silent',
	], { cwd: root, stdio: 'inherit', timeout: 120_000 });

	const read = (name) => readFile(join(root, 'dist', name), 'utf8');
	const robots = await read('robots.txt');
	assert.ok(robots.split('\n').includes(`Sitemap: ${site}/sitemap-index.xml`));
	const index = await read('sitemap-index.xml');
	assert.ok(index.includes(`<loc>${site}/sitemap-0.xml</loc>`));
	assert.match(index, /<lastmod>\d{4}-\d{2}-\d{2}<\/lastmod>/);
	const xml = await read('sitemap-0.xml');
	const entries = new Map();
	for (const [, entry] of xml.matchAll(/<url>([\s\S]*?)<\/url>/g)) {
		const loc = entry.match(/<loc>([^<]+)<\/loc>/)[1];
		assert.ok(!entries.has(loc), `Duplicate sitemap URL: ${loc}`);
		entries.set(loc, entry);
	}
	for (const path of ['/', '/ja/']) {
		const entry = entries.get(site + path);
		assert.ok(entry?.includes(`hreflang="en" href="${site}/"`));
		assert.ok(entry.includes(`hreflang="ja" href="${site}/ja/"`));
	}
	assert.doesNotMatch(xml, /\/(?:ja\/)?404(?:\/|\.html)?</);
	return entries;
}

test('sitemap tracks localized slugs, update dates and draft status across builds', async (t) => {
	// Keep fixture pages out of the deployable dist directory.
	const root = await mkdtemp(join(tmpdir(), 'freja-sitemap-'));
	t.after(() => rm(root, { recursive: true, force: true }));
	for (const path of ['src', 'public', 'astro.config.mjs', 'package.json', 'tsconfig.json', 'node_modules']) {
		await cp(join(project, path), join(root, path), {
			recursive: true,
			verbatimSymlinks: true,
			mode: constants.COPYFILE_FICLONE,
		});
	}

	const translations = [
		{ locale: '', date: '2026-09-23', removed: '' },
		{ locale: 'ja/', date: '2026-09-24', removed: 'updatedAt:' },
	];
	for (const rebuild of [false, true]) {
		for (const { locale, date, removed } of translations) {
			const guides = join(root, 'src/content/docs', locale, 'guides');
			await writeFile(join(guides, 'fixture.md'), [
				'---', 'title: Sitemap test', `slug: ${locale}guides/custom-route`,
				'publishedAt: 2026-09-01', rebuild ? removed : `updatedAt: ${date}`, '---', 'Test page.',
			].join('\n'));
			await writeFile(join(guides, 'withdrawn.md'), [
				'---', 'title: Publication test', `draft: ${rebuild}`, '---', 'Test page.',
			].join('\n'));
		}

		const entries = await buildSitemap(root);
		for (const { locale, date } of translations) {
			const prefix = `${site}/${locale}guides/`;
			assert.equal(entries.has(`${prefix}withdrawn/`), !rebuild);
			const entry = entries.get(`${prefix}custom-route/`);
			assert.ok(entry, `Missing sitemap entry for ${prefix}custom-route/`);
			const lastmod = entry.match(/<lastmod>([^<]+)<\/lastmod>/)?.[1];
			assert.equal(lastmod, rebuild ? undefined : date, prefix);
		}
	}
});
