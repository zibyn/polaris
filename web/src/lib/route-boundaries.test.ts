import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const srcRoot = path.resolve(new URL("../", import.meta.url).pathname);
const routesRoot = path.join(srcRoot, "routes");

const filesUnder = (dir: string): string[] =>
	readdirSync(dir).flatMap((name) => {
		const full = path.join(dir, name);
		if (statSync(full).isDirectory()) return filesUnder(full);
		return /\.tsx?$/.test(name) ? [full] : [];
	});

// isRoutePage is true for route modules under src/routes: colocated helpers
// live under a -prefixed directory (or file) and are not route pages.
const isRoutePage = (rel: string) =>
	!rel.split(path.sep).some((part) => part.startsWith("-"));

// resolveModule turns an import specifier into a file under src/routes, or
// undefined when it points elsewhere (lib, components, packages).
const resolveModule = (importer: string, specifier: string) => {
	let base: string | undefined;
	if (specifier.startsWith("#/routes/")) {
		base = path.join(routesRoot, specifier.slice("#/routes/".length));
	} else if (specifier.startsWith(".")) {
		base = path.resolve(path.dirname(importer), specifier);
	}
	if (!base) return undefined;
	for (const candidate of [
		base,
		`${base}.tsx`,
		`${base}.ts`,
		path.join(base, "index.tsx"),
		path.join(base, "index.ts"),
	]) {
		if (
			existsSync(candidate) &&
			statSync(candidate).isFile() &&
			candidate.startsWith(routesRoot + path.sep)
		) {
			return candidate;
		}
	}
	return undefined;
};

// importSpecifiers lists every module specifier imported or re-exported by
// source.
const importSpecifiers = (source: string) =>
	[
		...source.matchAll(
			/(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(["'])([^"']+)\1/g,
		),
	].map((match) => match[2]);

test("routes import no symbols from other route pages", () => {
	const bad: string[] = [];
	for (const file of filesUnder(routesRoot)) {
		const rel = path.relative(routesRoot, file);
		const source = readFileSync(file, "utf8");
		for (const specifier of importSpecifiers(source)) {
			const target = resolveModule(file, specifier);
			if (!target) continue;
			const targetRel = path.relative(routesRoot, target);
			if (!isRoutePage(targetRel) || targetRel === rel) continue;
			// The console layout route's useCan/Header/useMe are its shared
			// layout context, allowed for pages under /console.
			if (targetRel === path.join("console", "route.tsx")) continue;
			bad.push(`${rel} imports ${specifier}`);
		}
	}
	assert.deepEqual(bad, []);
});

test("route pages export only their Route (the console layout keeps its context hooks)", () => {
	const bad: string[] = [];
	for (const file of filesUnder(routesRoot)) {
		const rel = path.relative(routesRoot, file);
		if (!isRoutePage(rel)) continue;
		const allowed =
			rel === path.join("console", "route.tsx")
				? ["Route", "Header", "useMe", "useCan"]
				: ["Route"];
		const source = readFileSync(file, "utf8");
		for (const match of source.matchAll(
			/^export\s+(?:const|function|class|type|interface)\s+(\w+)/gm,
		)) {
			if (!allowed.includes(match[1])) bad.push(`${rel} exports ${match[1]}`);
		}
	}
	assert.deepEqual(bad, []);
});

test("only the shared query modules define query options or cache invalidation", () => {
	const exempt = new Set([
		path.join("lib", "queries.ts"),
		path.join("lib", "account-queries.ts"),
	]);
	const bad: string[] = [];
	for (const file of filesUnder(srcRoot)) {
		const rel = path.relative(srcRoot, file);
		if (rel.endsWith(".test.ts") || rel.endsWith(".test.tsx")) continue;
		if (exempt.has(rel)) continue;
		const source = readFileSync(file, "utf8");
		for (const pattern of [
			/\bqueryOptions\s*\(/,
			/\binfiniteQueryOptions\s*\(/,
			/\bqueryKey\s*:/,
			/\binvalidateQueries\s*\(/,
		]) {
			if (pattern.test(source)) bad.push(`${rel} matches ${pattern}`);
		}
	}
	assert.deepEqual(bad, []);
});
