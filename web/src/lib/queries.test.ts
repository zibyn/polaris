import assert from "node:assert/strict";
import { test } from "node:test";
import type { QueryClient } from "@tanstack/react-query";
import {
	invalidateAccountMe,
	invalidateAccountPasskeys,
	invalidateAccountSessions,
} from "./account-queries.ts";
import {
	invalidateApis,
	invalidateApplications,
	invalidateChannels,
	invalidatePolicy,
	invalidateProviders,
	invalidateRoles,
	invalidateSigningKeys,
	invalidateUser,
	invalidateUsers,
} from "./queries.ts";

// fakeClient records the keys each invalidate helper asks to refetch.
const fakeClient = () => {
	const keys: unknown[][] = [];
	const client = {
		invalidateQueries: async ({
			queryKey,
		}: {
			queryKey: readonly unknown[];
		}) => {
			keys.push([...queryKey]);
		},
	} as unknown as QueryClient;
	return { client, keys };
};

const assertKeys = async (
	run: (client: QueryClient) => unknown,
	expected: readonly (readonly unknown[])[],
) => {
	const { client, keys } = fakeClient();
	await run(client);
	const key = (k: readonly unknown[]) => JSON.stringify(k);
	assert.deepEqual(keys.map(key).sort(), expected.map(key).sort());
};

test("invalidateUser covers the user, their subresources, lists, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateUser(client, "S1"),
		[
			["user", "S1"],
			["sessions", "S1"],
			["passkeys", "S1"],
			["external-identities", "S1"],
			["users"],
			["roles"],
			["apis"],
			["applications"],
			["overview"],
			["audit"],
		],
	);
});

test("invalidateUsers covers every user subresource, list, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateUsers(client),
		[
			["user"],
			["sessions"],
			["passkeys"],
			["external-identities"],
			["users"],
			["roles"],
			["apis"],
			["applications"],
			["overview"],
			["audit"],
		],
	);
});

test("invalidateRoles covers the affected user, its subresources and counts", async () => {
	await assertKeys(
		(client) => invalidateRoles(client, "S1"),
		[
			["user", "S1"],
			["sessions", "S1"],
			["passkeys", "S1"],
			["external-identities", "S1"],
			["users"],
			["roles"],
			["apis"],
			["applications"],
			["overview"],
			["audit"],
		],
	);
	await assertKeys(
		(client) => invalidateRoles(client),
		[
			["user"],
			["sessions"],
			["passkeys"],
			["external-identities"],
			["users"],
			["roles"],
			["apis"],
			["applications"],
			["overview"],
			["audit"],
		],
	);
});

test("invalidateApplications covers applications, APIs, roles, users, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateApplications(client),
		[
			["applications"],
			["apis"],
			["roles"],
			["users"],
			["user"],
			["sessions"],
			["passkeys"],
			["external-identities"],
			["overview"],
			["audit"],
		],
	);
});

test("invalidateApis covers APIs, applications, roles, users, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateApis(client),
		[
			["apis"],
			["applications"],
			["roles"],
			["users"],
			["user"],
			["sessions"],
			["passkeys"],
			["external-identities"],
			["overview"],
			["audit"],
		],
	);
});

test("invalidateProviders covers providers, users' external identities, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateProviders(client),
		[["providers"], ["user"], ["external-identities"], ["overview"], ["audit"]],
	);
});

test("invalidateSigningKeys covers signing keys, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateSigningKeys(client),
		[["signing-keys"], ["overview"], ["audit"]],
	);
});

test("invalidatePolicy covers settings, overview and audit", async () => {
	await assertKeys(
		(client) => invalidatePolicy(client),
		[["settings"], ["overview"], ["audit"]],
	);
});

test("invalidateChannels covers channels, overview and audit", async () => {
	await assertKeys(
		(client) => invalidateChannels(client),
		[["channels"], ["overview"], ["audit"]],
	);
});

test("account invalidations cover the account me, sessions and passkeys keys", async () => {
	await assertKeys(
		(client) => invalidateAccountMe(client),
		[["account", "me"]],
	);
	await assertKeys(
		(client) => invalidateAccountSessions(client),
		[["account", "sessions"]],
	);
	await assertKeys(
		(client) => invalidateAccountPasskeys(client),
		[
			["account", "passkeys"],
			["account", "me"],
		],
	);
});
