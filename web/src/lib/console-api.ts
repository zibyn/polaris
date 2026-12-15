// The console signs in as the built-in public Application with code + PKCE
// and keeps the access token for this tab only; see oidc.ts.

import { oidcClient } from "#/lib/oidc.ts";

export { APIError } from "#/lib/oidc.ts";

export const { login, finishLogin, api, logout } = oidcClient({
	clientID: "polaris-console",
	home: "/console",
	apiPrefix: "/v1/management",
});

// apiPath names an API in a Management API path; identifiers are often URLs.
export const apiPath = (identifier: string) =>
	`/apis/${encodeURIComponent(identifier)}`;
