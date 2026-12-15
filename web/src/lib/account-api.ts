// The account center signs in as its built-in Application and calls the
// Account API; see oidc.ts.

import type { ProfileClaims } from "#/components/profile-details";
import { oidcClient } from "#/lib/oidc";

export { APIError } from "#/lib/oidc";

export const { finishLogin, api, forget, logout } = oidcClient({
	clientID: "polaris-account",
	home: "/account",
	apiPrefix: "/v1/account",
});

// AccountBrand is the 品牌 the account center wears: the Application's that
// sent the User here with ?client_id=, or the instance's (ADR 0034).
export type AccountBrand = {
	name?: string;
	logo?: string; // its path
	color?: string;
	palette?: Record<string, string>; // CSS properties the colour sets
	back?: { name: string; url: string }; // the Application's 首页地址
};

export type Identifier = {
	kind: "phone" | "email" | "username";
	value: string;
};
export type Me = ProfileClaims & {
	sub: string;
	createdAt: string;
	nickname?: string;
	// The avatar's URL.
	picture?: string;
	identifiers: Identifier[];
	hasPassword: boolean;
	passwordAllowed: boolean;
	// Whether the instance offers Passkey login at all.
	passkeyLogin: boolean;
	// Holds a Management API Role: the header links back to the console.
	admin: boolean;
	recentAuthUntil: string;
	twoFactor: {
		enabled: boolean;
		enabledAt?: string;
		recoveryCodesLeft: number;
		// Each factor's server-evaluated facts; the account center renders
		// them and never derives usable/removable from raw settings.
		factors: TwoFactorFacts;
	};
	externalIdentities: ExternalIdentity[];
	// The enabled Providers, to bind.
	providers: { id: string; name: string }[];
};
// FactorFacts is one second factor as /v1/account/me evaluates it.
export type FactorFacts = {
	added: boolean;
	usable: boolean;
	removable: boolean;
	// Why removing it is refused (409), when added and not removable.
	blocked?: string;
};
export type TwoFactorFacts = {
	totp: FactorFacts;
	passkey: FactorFacts;
	sms: FactorFacts;
	email: FactorFacts;
};
export type ExternalIdentity = {
	provider: string;
	name: string;
	enabled: boolean;
	boundAt: string;
};
export type TOTPSetup = { uri: string; secret: string };
export type Session = {
	id: string;
	kind: "browser" | "app";
	application: string;
	authTime: string;
	amr: string[];
	lastSeenAt: string;
	ip: string;
	userAgent: string;
	endedAt?: string;
	active: boolean;
	current: boolean;
};
export type Profile = ProfileClaims & { nickname?: string; picture?: string };
// One row of 最近登录; the server normalizes method.
export type Login = {
	at: string;
	result: "succeeded" | "failed" | "locked";
	method?:
		| "password"
		| "code"
		| "passkey"
		| "provider"
		| "totp"
		| "recovery_code";
	twoFactor?: boolean;
	application: string;
	ip?: string;
	userAgent?: string;
	lockedUntil?: string;
};
