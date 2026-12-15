import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import ts from "typescript";

const web = new URL("../../", import.meta.url).pathname;
const management = JSON.parse(
	readFileSync(
		new URL(
			"../../../internal/management/testdata/openapi.json",
			import.meta.url,
		),
		"utf8",
	),
);
const login = JSON.parse(
	readFileSync(
		new URL("../../../internal/login/challenge.openapi.json", import.meta.url),
		"utf8",
	),
);

// programFor parses each source file once for all its contract tests.
const programs = new Map<
	string,
	{ program: ts.Program; checker: ts.TypeChecker }
>();
const programFor = (file: string) => {
	const path = `${web}${file}`;
	let loaded = programs.get(path);
	if (!loaded) {
		const program = ts.createProgram([path], {
			target: ts.ScriptTarget.ES2022,
			module: ts.ModuleKind.ESNext,
			moduleResolution: ts.ModuleResolutionKind.Bundler,
			allowImportingTsExtensions: true,
			noEmit: true,
			skipLibCheck: true,
		});
		loaded = { program, checker: program.getTypeChecker() };
		programs.set(path, loaded);
	}
	return loaded;
};

// declaredFields reads the property names of a type from its TypeScript
// source, so a contract test checks the declaration itself, not a copy.
const declaredFields = (file: string, name: string) => {
	const { program, checker } = programFor(file);
	const source = program.getSourceFile(`${web}${file}`);
	if (!source) throw new Error(`no source file ${file}`);
	const symbol = checker.getSymbolAtLocation(source);
	if (!symbol) throw new Error(`no module ${file}`);
	const exported = checker
		.getExportsOfModule(symbol)
		.find((s) => s.name === name);
	if (!exported) throw new Error(`no exported type ${name} in ${file}`);
	const type = checker.getDeclaredTypeOfSymbol(exported);
	return checker
		.getPropertiesOfType(type)
		.map((p) => p.name)
		.sort();
};

const fieldsOf = (doc: typeof management, schema: string) =>
	Object.keys(doc.components.schemas[schema].properties ?? {}).sort();

// Contract tests compare the Web API types with the backend OpenAPI
// fixtures. Covered by the Management API fixture: Identifier, User,
// UserDetail, Invite, Role, RoleInfo, ManagementMe, ManagementBrand, Policy,
// ProviderInfo, ChannelSettings, ChannelPlugin, ChannelField, ProviderType,
// ProviderField, SigningKey, AndroidApp, ApplicationSettings, Application,
// LoginMethods, PermissionInfo, RoleDef, APIDef, ApplicationRoles, Day,
// Overview, AuditEvent, ManagementSession and ManagementExternalIdentity.
// Covered by the direct auth API fixture: Profile, ProfileClaims and Address.
//
// The Account API has no OpenAPI fixture in the repository. Its types use the
// same shared shapes (Identifier, ProfileClaims, ExternalIdentity, Session,
// BrandBase) and differ only where the Account API does:
// - AccountMe is /v1/account/me: ProfileClaims plus the signed-in User facts,
//   the server-evaluated twoFactor facts, AccountExternalIdentity and
//   providers.
// - AccountBrand is /v1/account/brand: logo is already its path, plus palette
//   and back; its name/color come from BrandBase.
// - AccountSession is /v1/account/sessions: Session plus current, no
//   expiresAt (the Management API's Session has expiresAt, no current).
// - AccountExternalIdentity is /me's externalIdentities: ExternalIdentity
//   plus boundAt (the Management API calls the same moment createdAt).
// - FactorFacts, TwoFactorFacts, TOTPSetup and Login are Account API only.
const contract = (type: string, schema: string) =>
	test(`${type} matches the ${schema} fields`, () => {
		assert.deepEqual(
			declaredFields("src/lib/api-types.ts", type),
			fieldsOf(management, schema),
		);
	});

contract("Identifier", "Identifier");
contract("User", "User");
contract("UserDetail", "UserDetail");
contract("Invite", "Invite");
contract("Role", "Role");
contract("RoleInfo", "RoleInfo");
contract("ManagementMe", "MeOutputBody");
contract("ManagementBrand", "Brand");
contract("Policy", "Policy");
contract("ProviderInfo", "ProviderInfo");
contract("ChannelSettings", "Settings");
contract("ChannelPlugin", "Plugin");
contract("ChannelField", "Field");
contract("ProviderType", "Type");
contract("ProviderField", "ConfigField");
contract("SigningKey", "SigningKey");
contract("AndroidApp", "AndroidApp");
contract("ApplicationSettings", "ApplicationSettings");
contract("Application", "Application");
contract("LoginMethods", "LoginMethods");
contract("PermissionInfo", "PermissionInfo");
contract("RoleDef", "RoleDef");
contract("APIDef", "API");
contract("ApplicationRoles", "ApplicationRoles");
contract("Day", "Day");
contract("Overview", "OverviewOutputBody");
contract("AuditEvent", "AuditEvent");
contract("ManagementSession", "Session");
contract("ManagementExternalIdentity", "ExternalIdentity");
contract("Address", "Address");

test("ProfileClaims and Profile match the direct auth API's profile fields", () => {
	const profile = fieldsOf(login, "Profile");
	assert.deepEqual(declaredFields("src/lib/api-types.ts", "Profile"), profile);
	const details = profile.filter((f) => f !== "nickname" && f !== "picture");
	assert.deepEqual(
		declaredFields("src/lib/api-types.ts", "ProfileClaims"),
		details,
	);
	for (const f of details) {
		assert.ok(
			fieldsOf(management, "UserDetail").includes(f),
			`UserDetail has ProfileClaims field ${f}`,
		);
	}
	const address = Object.keys(
		login.components.schemas.Profile.properties.address.properties,
	).sort();
	assert.deepEqual(declaredFields("src/lib/api-types.ts", "Address"), address);
});

const source = (file: string) => readFileSync(`${web}${file}`, "utf8");

test("API types have one home in lib, not in the API modules or components", () => {
	for (const file of ["src/lib/console-api.ts", "src/lib/account-api.ts"]) {
		assert.doesNotMatch(source(file), /export\s+(?:type|interface)\s/, file);
		assert.doesNotMatch(
			source(file),
			/from\s+["']#\/components\//,
			`${file} imports from a component`,
		);
	}
	assert.doesNotMatch(
		source("src/components/profile-details.tsx"),
		/export\s+(?:type|interface)\s+(?:ProfileClaims|Address)\b/,
	);
	assert.match(source("src/lib/api-types.ts"), /export type ProfileClaims\b/);
});
