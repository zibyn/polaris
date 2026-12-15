import assert from "node:assert/strict";
import { test } from "node:test";
import { tabSearch } from "./tabs.ts";

test("?tab= accepts the keys the page's tabs carry and falls back to the first", () => {
	const schema = tabSearch(["login", "brand", "terms"] as const);
	assert.deepEqual(schema.safeParse({ tab: "brand" }).data, { tab: "brand" });
	assert.deepEqual(schema.safeParse({ tab: "terms" }).data, { tab: "terms" });
	// Missing or unknown tab lands on the first tab, left out of the URL.
	assert.deepEqual(schema.safeParse({}).data, { tab: "login" });
	assert.deepEqual(schema.safeParse({ tab: "nope" }).data, { tab: "login" });
});
