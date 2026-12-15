// Account center queries: keys, fetches and the invalidations its mutations
// call. Pages call these instead of spelling keys.
import { type QueryClient, queryOptions } from "@tanstack/react-query";
import { api } from "#/lib/account-api.ts";
import type {
	AccountBrand,
	AccountMe,
	AccountSession,
	Login,
} from "#/lib/api-types";
import type { Passkey } from "#/lib/passkey";

export const accountMeQuery = queryOptions({
	queryKey: ["account", "me"],
	queryFn: () => api<AccountMe>("/me"),
	retry: false,
});

export const accountSessionsQuery = queryOptions({
	queryKey: ["account", "sessions"],
	queryFn: () => api<{ sessions: AccountSession[] }>("/sessions"),
});

export const accountLoginsQuery = queryOptions({
	queryKey: ["account", "logins"],
	queryFn: () => api<{ logins: Login[]; failedCount: number }>("/logins"),
});

// The Application that sent the User here, read once: the sign-in round
// trip brings the query string back, a Provider's return does not.
export const accountBrandQuery = queryOptions({
	queryKey: ["account", "brand"],
	queryFn: () =>
		api<AccountBrand>(
			`/brand?${new URLSearchParams({ client_id: new URLSearchParams(location.search).get("client_id") ?? "" })}`,
		),
	staleTime: Number.POSITIVE_INFINITY,
});

export const accountPasskeysQuery = queryOptions({
	queryKey: ["account", "passkeys"],
	queryFn: () => api<{ passkeys: Passkey[] }>("/passkeys"),
});

export const invalidateAccountMe = (client: QueryClient) =>
	client.invalidateQueries({ queryKey: accountMeQuery.queryKey });

export const invalidateAccountSessions = (client: QueryClient) =>
	client.invalidateQueries({ queryKey: accountSessionsQuery.queryKey });

export const invalidateAccountPasskeys = (client: QueryClient) =>
	Promise.all([
		client.invalidateQueries({ queryKey: accountPasskeysQuery.queryKey }),
		client.invalidateQueries({ queryKey: accountMeQuery.queryKey }),
	]);
