// The Web API's response types, one source for the console and the account
// center. Field-level contract tests in api-types.test.ts compare them with
// the backend's OpenAPI fixtures.

export type Identifier = {
	kind: "phone" | "email" | "username";
	value: string;
};

export type Address = {
	formatted?: string;
	street_address?: string;
	locality?: string;
	region?: string;
	postal_code?: string;
	country?: string;
};
// ProfileClaims is named as the claims are, as the server sends them.
export type ProfileClaims = {
	name?: string;
	given_name?: string;
	family_name?: string;
	middle_name?: string;
	profile?: string;
	website?: string;
	gender?: string;
	birthdate?: string;
	zoneinfo?: string;
	locale?: string;
	address?: Address;
	updated_at?: number;
};
export type Profile = ProfileClaims & { nickname?: string; picture?: string };

export type Role = { api: string; key: string; name: string };
export type User = {
	sub: string;
	createdAt: string;
	disabledAt?: string;
	pending: boolean; // 待激活: created by an admin, no password of their own yet
	identifiers: Identifier[];
	roles: Role[];
	lastLoginAt?: string; // lists only: latest sign-in still in the audit log
};
// Invite is what a User's 注册邀请 has come to: none 没发出过（撤销了、过期了
// 也算）, sent 有一条还没被接受的链接（expiresAt 是它的期限）, accepted 上一
// 条已经被本人用掉.
export type Invite = {
	state: "none" | "sent" | "accepted";
	expiresAt?: string;
};
export type UserDetail = User &
	ProfileClaims & {
		nickname?: string;
		// The avatar's URL.
		picture?: string;
		hasPassword: boolean;
		twoFactor: boolean;
		twoFactorOrPasskey: boolean;
		// The phone number, the email, added as a second factor.
		smsFactor: boolean;
		emailFactor: boolean;
		invite: Invite;
	};
export type RoleInfo = Role & { apiName: string; builtin: boolean };

// Me is the Management API's caller (/me); AccountMe is the Account API's
// signed-in User, with the 用户资料 claims and the account center's facts.
export type ManagementMe = {
	sub: string;
	identifier: string;
	permissions: string[];
};
export type AccountMe = ProfileClaims & {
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
	externalIdentities: AccountExternalIdentity[];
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

// Session is the fields both APIs give a Session: the Management API adds
// expiresAt, the Account API adds current and has no expiresAt.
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
};
export type ManagementSession = Session & { expiresAt: string };
export type AccountSession = Session & { current: boolean };

// ExternalIdentity is the fields both APIs give a bound Provider: the
// Management API calls when it was bound createdAt, the Account API boundAt.
export type ExternalIdentity = {
	provider: string;
	name: string;
	enabled: boolean;
};
export type ManagementExternalIdentity = ExternalIdentity & {
	createdAt: string;
};
export type AccountExternalIdentity = ExternalIdentity & {
	boundAt: string;
};

export type AuditEvent = {
	id: number;
	at: string;
	event: string;
	sub?: string;
	user?: string; // sub's primary Identifier; absent once deleted
	byUser?: string; // detail.by's, likewise
	detail: Record<string, unknown>;
};

export type Day = { day: string; users: number; logins: number };
export type Overview = {
	users: number;
	loginsToday: number;
	liveSessions: number;
	applications: number;
	sendsLastDay: number;
	dailySendLimit: number;
	trend: Day[]; // 7 days, today last
};

export type ChannelField = {
	key: string;
	label: string;
	type: "text" | "number" | "url";
	secret: boolean;
	optional: boolean;
	help?: string;
};
export type ChannelPlugin = {
	key: string;
	name: string;
	kinds: ("phone" | "email")[];
	fields: ChannelField[];
};
// A Provider type's field; an immutable one is set only when adding.
export type ProviderField = ChannelField & { immutable: boolean };
export type ProviderType = {
	key: string;
	name: string;
	fields: ProviderField[];
};
export type ProviderInfo = {
	id: string;
	type: string;
	name: string;
	enabled: boolean;
	config: Record<string, string>;
	secrets: Record<string, string>; // field → when it was last set
	createdAt: string;
	bound: number;
	onlyLoginPath: number; // bound Users with no other way to sign in
	callbackUrl: string;
};
export type ChannelSettings = {
	kind: "phone" | "email";
	plugin: string;
	config: Record<string, string>;
	secrets: Record<string, string>; // field → when it was last set
	updatedAt: string;
};

export type Policy = {
	passwordLogin: "off" | "on";
	requirePhone: boolean;
	dailySendLimit: number;
	termsUrl: string;
	privacyUrl: string;
	termsUrlEn?: string; // English login pages link it; absent, the Chinese one
	privacyUrlEn?: string;
	termsVersion: string;
	auditRetentionDays: number;
	adminsNeedTwoFactor: boolean;
	passkeyLogin: boolean;
	openRegistration: boolean;
	brand?: ManagementBrand; // absent for none: the plain Polaris look
};
// Brand is a 品牌 (ADR 0028): the instance's, or an Application's own items
// over it. In the Management API logo is a reference the upload returned,
// served at /brand-logos/{logo}. AccountBrand is the account center's view:
// logo is already its path, with the derived palette and way back.
type BrandBase = { name?: string; color?: string };
export type ManagementBrand = BrandBase & { logo?: string };
export type AccountBrand = BrandBase & {
	logo?: string; // its path
	palette?: Record<string, string>; // CSS properties the colour sets
	back?: { name: string; url: string }; // the Application's 首页地址
};
export type SigningKey = { kid: string; createdAt: string; current: boolean };

export type AndroidApp = {
	packageName: string;
	sha256CertFingerprints: string[];
};
export type ApplicationSettings = {
	name: string;
	redirectUris: string[];
	postLogoutRedirectUris: string[];
	defaultApi?: string;
	sessionIdleTimeout?: number; // seconds; 0 or absent for the default
	sessionMaxLifetime?: number; // seconds from the last sign-in; 0 or absent for the default
	refreshTokens: boolean;
	requireRole?: boolean; // needs defaultApi; not for m2m
	webhookUrl?: string;
	webhookSecret?: string; // write-only; empty keeps the stored one
	backchannelLogoutUri?: string; // confidential only; empty for none
	homeUrl?: string; // 首页地址, the account center's way back; empty for none
	appleAppIds: string[];
	androidApps: AndroidApp[];
	jwks?: { keys: unknown[] }; // Application 公钥; absent keeps the stored set
	loginMethods?: LoginMethods; // absent follows the instance (ADR 0027)
	brand?: ManagementBrand; // its own items; absent ones follow the instance (ADR 0028)
};
// LoginMethods are an Application's own 登录方式; it offers those the
// instance has on too.
export type LoginMethod = "sms" | "email" | "password" | "passkey";
export type LoginMethods = { methods: LoginMethod[]; providers: string[] };
// TokenAuthMethod is the 客户端认证方式; none for a public Application.
export type TokenAuthMethod =
	| "none"
	| "client_secret_basic"
	| "private_key_jwt";
export type Application = ApplicationSettings & {
	clientId: string;
	type: "public" | "confidential" | "m2m";
	builtin: boolean;
	tokenAuthMethod: TokenAuthMethod;
	createdAt: string;
	webhookSecretUpdatedAt?: string;
	noLoginMethod?: boolean; // its own login methods and the instance's have none in common
};
export type PermissionInfo = { key: string; name: string; builtin: boolean };
export type RoleDef = {
	key: string;
	name: string;
	builtin: boolean;
	default: boolean; // given to every User created later; business APIs only
	permissions: string[];
	users: number;
	applications: number;
};
export type APIDef = {
	identifier: string;
	name: string;
	builtin: boolean;
	permissions: PermissionInfo[];
	roles: RoleDef[];
};
// The Roles an M2M Application holds on its API (its default API).
export type ApplicationRoles = { api: string; roles: string[] };

export type TOTPSetup = { uri: string; secret: string };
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
