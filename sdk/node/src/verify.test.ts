import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, test } from "node:test";
import {
	accessTokenVerifier,
	PolarisAuthError,
	requireEntitlements,
} from "./index.ts";
import { type FakeOP, startFakeOP } from "./testing/fake-op.ts";

type VectorClaims = { sub: string; client_id: string; entitlements: string[] };
type VectorCase = {
	name: string;
	token: string | null;
	require?: string[];
	expect: { status: number; claims?: VectorClaims };
};
type Vectors = {
	issuer: string;
	audience: string;
	jwks: { keys: Record<string, unknown>[] };
	cases: VectorCase[];
};

const vectors = JSON.parse(
	readFileSync(
		new URL("../../testdata/access-token-vectors.json", import.meta.url),
		"utf8",
	),
) as Vectors;

let op: FakeOP;
let verifyAccessToken: ReturnType<typeof accessTokenVerifier>;
before(async () => {
	const port = Number(new URL(vectors.issuer).port);
	op = await startFakeOP(port, { jwks: vectors.jwks });
	assert.equal(op.issuer, vectors.issuer);
	verifyAccessToken = accessTokenVerifier({
		issuer: vectors.issuer,
		audience: vectors.audience,
	});
});
after(() => op.close());

const rejected = (status: number) => (err: unknown) =>
	err instanceof PolarisAuthError && err.status === status;

for (const c of vectors.cases) {
	test(c.name, async () => {
		if (c.expect.status === 401) {
			await assert.rejects(verifyAccessToken(c.token), rejected(401));
			return;
		}
		const claims = await verifyAccessToken(c.token);
		if (c.expect.status === 403) {
			assert.throws(
				() => requireEntitlements(claims, ...(c.require ?? [])),
				rejected(403),
			);
			return;
		}
		assert.equal(c.expect.status, 200);
		requireEntitlements(claims, ...(c.require ?? []));
		assert.ok(c.expect.claims);
		assert.equal(claims.sub, c.expect.claims.sub);
		assert.equal(claims.client_id, c.expect.claims.client_id);
		assert.deepEqual(claims.entitlements, c.expect.claims.entitlements);
	});
}
