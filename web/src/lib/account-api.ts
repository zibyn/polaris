// The account center signs in as its built-in Application and calls the
// Account API; see oidc.ts.

import { oidcClient } from "#/lib/oidc.ts";

export { APIError } from "#/lib/oidc.ts";

export const { finishLogin, api, forget, logout } = oidcClient({
	clientID: "polaris-account",
	home: "/account",
	apiPrefix: "/v1/account",
});
