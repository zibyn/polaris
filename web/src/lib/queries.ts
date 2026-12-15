// Console queries shared across pages: each one's key, fetch, and how a
// write keeps the cache right. Pages call these instead of spelling keys.
import {
	infiniteQueryOptions,
	type QueryClient,
	queryOptions,
	useMutation,
	useQueryClient,
} from "@tanstack/react-query";
import type {
	APIDef,
	Application,
	ApplicationRoles,
	ApplicationSettings,
	AuditEvent,
	ChannelPlugin,
	ChannelSettings,
	ManagementExternalIdentity,
	ManagementMe,
	ManagementSession,
	Overview,
	Policy,
	ProviderInfo,
	ProviderType,
	RoleInfo,
	SigningKey,
	User,
	UserDetail,
} from "#/lib/api-types";
import { replaceApplication, settingsOf } from "#/lib/apps.ts";
import { api } from "#/lib/console-api.ts";
import { saved } from "#/lib/notify.ts";
import type { Passkey } from "#/lib/passkey";

type Applications = { applications: Application[] };

// key is the single place console query keys are spelled.
const key = {
	me: ["me"] as const,
	overview: ["overview"] as const,
	audit: ["audit"] as const,
	recentAudit: ["audit", "recent"] as const,
	applications: ["applications"] as const,
	apis: ["apis"] as const,
	providers: ["providers"] as const,
	roles: ["roles"] as const,
	users: ["users"] as const,
	userRoot: ["user"] as const,
	user: (sub: string) => ["user", sub] as const,
	sessionsRoot: ["sessions"] as const,
	sessions: (sub: string) => ["sessions", sub] as const,
	passkeysRoot: ["passkeys"] as const,
	passkeys: (sub: string) => ["passkeys", sub] as const,
	externalIdentitiesRoot: ["external-identities"] as const,
	externalIdentities: (sub: string) => ["external-identities", sub] as const,
	signingKeys: ["signing-keys"] as const,
	channels: ["channels"] as const,
	settings: ["settings"] as const,
};

const invalidate = (
	client: QueryClient,
	keys: readonly (readonly unknown[])[],
) =>
	Promise.all(keys.map((queryKey) => client.invalidateQueries({ queryKey })));

export const meQuery = queryOptions({
	queryKey: key.me,
	queryFn: () => api<ManagementMe>("/me"),
	retry: false,
});

export const overviewQuery = queryOptions({
	queryKey: key.overview,
	queryFn: () => api<Overview>("/overview"),
});

export const recentAuditQuery = queryOptions({
	queryKey: key.recentAudit,
	queryFn: () => api<{ events: AuditEvent[] }>("/audit?limit=10"),
});

const auditPageSize = 50;
// day turns a local yyyy-mm-dd into the instant it starts, days later.
const day = (s: string, days = 0) => {
	const d = new Date(`${s}T00:00`);
	d.setDate(d.getDate() + days);
	return d.toISOString();
};

export const auditEventsQuery = ({
	event,
	sub,
	since,
	until,
}: {
	event: string;
	sub: string;
	since: string;
	until: string;
}) =>
	infiniteQueryOptions({
		queryKey: ["audit", event, sub, since, until],
		initialPageParam: 0,
		queryFn: ({ pageParam }) =>
			api<{ events: AuditEvent[] }>(
				`/audit?${new URLSearchParams({
					event,
					sub,
					limit: `${auditPageSize}`,
					...(since && { since: day(since) }),
					...(until && { until: day(until, 1) }),
					...(pageParam && { before: `${pageParam}` }),
				})}`,
			),
		getNextPageParam: (last) =>
			last.events.length === auditPageSize ? last.events.at(-1)?.id : undefined,
	});

export const applicationsQuery = queryOptions({
	queryKey: key.applications,
	queryFn: () => api<Applications>("/applications"),
});

// applicationRolesQuery reads the Roles an M2M Application holds on its API.
export const applicationRolesQuery = (clientId: string) =>
	queryOptions({
		queryKey: ["applications", clientId, "roles"] as const,
		queryFn: () => api<ApplicationRoles>(`/applications/${clientId}/roles`),
	});

export const apisQuery = queryOptions({
	queryKey: key.apis,
	queryFn: () => api<{ apis: APIDef[] }>("/apis"),
});

export const providersQuery = queryOptions({
	queryKey: key.providers,
	queryFn: () =>
		api<{ types: ProviderType[]; providers: ProviderInfo[] }>("/providers"),
});

export const rolesQuery = queryOptions({
	queryKey: key.roles,
	queryFn: () => api<{ roles: RoleInfo[] }>("/roles"),
});

export type UserFilters = {
	q: string;
	api: string;
	role: string;
	provider: string;
	status: "any" | "active" | "pending";
};

const userPageSize = 50;

export const usersQuery = ({
	q,
	api: roleAPI,
	role,
	provider,
	status,
}: UserFilters) =>
	infiniteQueryOptions({
		queryKey: ["users", q, roleAPI, role, provider, status],
		initialPageParam: 0,
		queryFn: ({ pageParam }) =>
			api<{ users: User[]; hasMore: boolean }>(
				`/users?${new URLSearchParams({ q, api: roleAPI, role, provider, status, limit: `${userPageSize}`, offset: `${pageParam}` })}`,
			),
		getNextPageParam: (last, pages) =>
			last.hasMore ? pages.length * userPageSize : undefined,
	});

export const userSearchQuery = (term: string) =>
	queryOptions({
		queryKey: ["users", "search", term] as const,
		queryFn: () =>
			api<{ users: User[]; hasMore: boolean }>(
				`/users?${new URLSearchParams({ q: term, limit: "5" })}`,
			),
	});

export const userQuery = (sub: string) =>
	queryOptions({
		queryKey: key.user(sub),
		queryFn: () => api<UserDetail>(`/users/${encodeURIComponent(sub)}`),
	});

export const userSessionsQuery = (sub: string) =>
	queryOptions({
		queryKey: key.sessions(sub),
		queryFn: () =>
			api<{ sessions: ManagementSession[] }>(
				`/users/${encodeURIComponent(sub)}/sessions`,
			),
	});

export const userPasskeysQuery = (sub: string) =>
	queryOptions({
		queryKey: key.passkeys(sub),
		queryFn: () =>
			api<{ passkeys: Passkey[] }>(
				`/users/${encodeURIComponent(sub)}/passkeys`,
			),
	});

export const userExternalIdentitiesQuery = (sub: string) =>
	queryOptions({
		queryKey: key.externalIdentities(sub),
		queryFn: () =>
			api<{ externalIdentities: ManagementExternalIdentity[] }>(
				`/users/${encodeURIComponent(sub)}/external-identities`,
			),
	});

export const signingKeysQuery = queryOptions({
	queryKey: key.signingKeys,
	queryFn: () => api<{ keys: SigningKey[] }>("/signing-keys"),
});

export const settingsKey = key.settings;

export const policyQuery = queryOptions({
	queryKey: key.settings,
	queryFn: () => api<Policy>("/settings"),
});

export const channelsQuery = queryOptions({
	queryKey: key.channels,
	queryFn: () =>
		api<{ plugins: ChannelPlugin[]; channels: ChannelSettings[] }>("/channels"),
});

// invalidateUser refetches what a change to one User shows up in: their
// page, the Users list, Role counts, the overview and the audit log.
export const invalidateUser = (client: QueryClient, sub: string) =>
	invalidate(client, [
		key.user(sub),
		key.sessions(sub),
		key.passkeys(sub),
		key.externalIdentities(sub),
		key.users,
		key.roles,
		key.apis,
		key.applications,
		key.overview,
		key.audit,
	]);

// invalidateUsers covers changes that can touch any User, such as making or
// importing them: every User subresource, list and count, the overview and
// the audit log.
export const invalidateUsers = (client: QueryClient) =>
	invalidate(client, [
		key.userRoot,
		key.sessionsRoot,
		key.passkeysRoot,
		key.externalIdentitiesRoot,
		key.users,
		key.roles,
		key.apis,
		key.applications,
		key.overview,
		key.audit,
	]);

// invalidateRoles covers Role assignment everywhere: the affected Users
// (or every User when sub is omitted), Role counts, API resources, the
// Applications that hold Roles, the overview and the audit log.
export const invalidateRoles = (client: QueryClient, sub?: string) =>
	invalidate(client, [
		sub ? key.user(sub) : key.userRoot,
		sub ? key.sessions(sub) : key.sessionsRoot,
		sub ? key.passkeys(sub) : key.passkeysRoot,
		sub ? key.externalIdentities(sub) : key.externalIdentitiesRoot,
		key.users,
		key.roles,
		key.apis,
		key.applications,
		key.overview,
		key.audit,
	]);

// invalidateApplications covers Application changes: the list and detail
// (including its Roles), API resources and Role counts, User subresources,
// the overview and the audit log.
export const invalidateApplications = (client: QueryClient) =>
	invalidate(client, [
		key.applications,
		key.apis,
		key.roles,
		key.users,
		key.userRoot,
		key.sessionsRoot,
		key.passkeysRoot,
		key.externalIdentitiesRoot,
		key.overview,
		key.audit,
	]);

// invalidateApis covers API resource and Role definition changes, including
// the assignments they carry away.
export const invalidateApis = (client: QueryClient) =>
	invalidate(client, [
		key.apis,
		key.applications,
		key.roles,
		key.users,
		key.userRoot,
		key.sessionsRoot,
		key.passkeysRoot,
		key.externalIdentitiesRoot,
		key.overview,
		key.audit,
	]);

export const invalidateProviders = (client: QueryClient) =>
	invalidate(client, [
		key.providers,
		key.userRoot,
		key.externalIdentitiesRoot,
		key.overview,
		key.audit,
	]);

export const invalidateSigningKeys = (client: QueryClient) =>
	invalidate(client, [key.signingKeys, key.overview, key.audit]);

export const invalidatePolicy = (client: QueryClient) =>
	invalidate(client, [key.settings, key.overview, key.audit]);

export const invalidateChannels = (client: QueryClient) =>
	invalidate(client, [key.channels, key.overview, key.audit]);

// useAPIMutation runs a Management API write and refreshes what it changed.
// Pass onError for an action outside a form; a form shows the error itself.
export function useAPIMutation<T>(
	fn: (v: T) => Promise<unknown>,
	onError?: (e: Error) => void,
) {
	const client = useQueryClient();
	return useMutation({
		mutationFn: fn,
		onSuccess: () => invalidateApis(client),
		onError,
	});
}

// useSaveApplication writes a few settings and sends the rest back as they
// were, read from the cache. What it sent goes into the cache at once, so
// a save right after another doesn't undo it.
export function useSaveApplication(app: Application) {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async (patch: Partial<ApplicationSettings>) => {
			const latest =
				client
					.getQueryData<Applications>(applicationsQuery.queryKey)
					?.applications.find((a) => a.clientId === app.clientId) ?? app;
			await api(`/applications/${app.clientId}`, {
				method: "PUT",
				body: { ...settingsOf(latest), ...patch },
			});
			return patch;
		},
		onSuccess: (patch) => {
			patchApplication(client, app.clientId, () => patch);
			return invalidateApplications(client);
		},
	});
}

// patchApplication writes into the cache what the server now holds, e.g. a
// Logo just uploaded, so the next save sends it back.
export const patchApplication = (
	client: QueryClient,
	clientId: string,
	patch: (a: Application) => Partial<Application>,
) =>
	client.setQueryData<Applications>(applicationsQuery.queryKey, (d) =>
		replaceApplication(d, clientId, (a) => ({ ...a, ...patch(a) })),
	);

// patchPolicyBrandLogo writes the Logo just uploaded into the cached Policy,
// so the next save sends it back.
export const patchPolicyBrandLogo = (
	client: QueryClient,
	logo: string | undefined,
) =>
	client.setQueryData<Policy>(
		policyQuery.queryKey,
		(p) => p && { ...p, brand: { ...p.brand, logo } },
	);

// useSavePolicy saves one section: PUT /settings takes the whole Policy, so
// the rest goes back as it was, read from the cache. A save writes what it
// sent into the cache at once, so another section's save before the refetch
// doesn't undo it. It toasts 已保存 itself.
export function useSavePolicy() {
	const client = useQueryClient();
	return useMutation({
		mutationKey: settingsKey,
		mutationFn: async (patch: Partial<Policy>) => {
			const body = { ...client.getQueryData<Policy>(settingsKey), ...patch };
			await api("/settings", { method: "PUT", body });
			return body;
		},
		onSuccess: (body) => {
			client.setQueryData(settingsKey, body);
			saved();
			return invalidatePolicy(client);
		},
	});
}
