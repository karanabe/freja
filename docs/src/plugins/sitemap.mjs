import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import sitemap from '@astrojs/sitemap';

/**
 * @param {Record<string, { lang: string }>} locales Starlight locales.
 * @returns {import('astro').AstroIntegration}
 */
export default function sitemapWithLastmod(locales) {
	const dates = new Map();
	const integration = sitemap({
		i18n: {
			defaultLocale: 'root',
			locales: Object.fromEntries(Object.entries(locales).map(([key, locale]) => [key, locale.lang])),
		},
		serialize(item) {
			const lastmod = dates.get(item.url);
			return lastmod ? { ...item, lastmod } : item;
		},
	});

	// Keep the integration name so Starlight skips its default sitemap generator.
	const generate = integration.hooks['astro:build:done'];
	if (!generate) throw new Error('Missing @astrojs/sitemap build hook');
	integration.hooks['astro:build:done'] = async (context) => {
		dates.clear();
		// Read the rendered metadata so custom slugs and fallback translations
		// use the same URL and updatedAt as the published page.
		for (const files of context.assets.values()) {
			for (const file of files) {
				if (!file.pathname.endsWith('.html')) continue;
				const html = await readFile(file, 'utf8');
				const head = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i)?.[1] ?? '';
				const modified = head.match(/<meta\b(?=[^>]*\bproperty="article:modified_time")[^>]*\bcontent="([^"]+)"/i)?.[1];
				if (!modified) continue;
				const canonical = head.match(/<link\b(?=[^>]*\brel="canonical")[^>]*\bhref="([^"]+)"/i)?.[1];
				if (canonical) dates.set(canonical, modified);
			}
		}

		// @astrojs/sitemap expands dates to timestamps. Format both the index
		// and its sitemaps at day precision before emitting the final files.
		const staging = await mkdtemp(join(tmpdir(), 'astro-sitemap-'));
		try {
			// Only report the final files in normal build logs.
			const logger = context.logger.fork('sitemap:staging');
			logger.info = logger.debug;
			await generate({ ...context, dir: pathToFileURL(staging), logger });
			for (const name of await readdir(staging)) {
				const xml = await readFile(join(staging, name), 'utf8');
				const dated = xml.replace(/(<lastmod>\d{4}-\d{2}-\d{2})T[^<]+(?=<\/lastmod>)/g, '$1');
				await writeFile(new URL(name, context.dir), dated);
				context.logger.info(`Created ${name}`);
			}
		} finally {
			await rm(staging, { recursive: true, force: true });
		}
	};
	return integration;
}
