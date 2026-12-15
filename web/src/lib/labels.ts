// Names for Identifiers and login methods (docs/spec/consoles.md). One table
// feeds the account center, audit log, app settings, login preview and
// settings: adding a method only changes this file once. Pure TypeScript:
// tested with node --test.
import type { Identifier, LoginMethod } from "./api-types.ts";

const identifierTable = {
	phone: { label: "手机号", channel: "短信" },
	email: { label: "邮箱", channel: "邮件" },
	username: { label: "用户名" },
} as const;

// kindName is what each kind of Identifier is called.
export const kindName: Record<Identifier["kind"], string> = {
	phone: identifierTable.phone.label,
	email: identifierTable.email.label,
	username: identifierTable.username.label,
};

// identifierChannel is the channel that carries an Identifier kind's code.
export const identifierChannel = {
	phone: identifierTable.phone.channel,
	email: identifierTable.email.channel,
};

type LoginMethodRow = {
	key: string;
	label: string;
	failure?: string;
	locked?: string;
	amr?: readonly string[];
	app?: true;
};

const loginMethods = [
	{ key: "sms", label: "短信验证码", failure: "验证码错误", app: true },
	{ key: "email", label: "邮箱验证码", failure: "验证码错误", app: true },
	{
		key: "password",
		label: "密码",
		failure: "密码错误",
		locked: "密码",
		amr: ["pwd"],
		app: true,
	},
	{ key: "passkey", label: "Passkey", amr: ["hwk", "swk"], app: true },
	{ key: "code", label: "验证码", failure: "验证码错误", amr: ["sms", "otp"] },
	{ key: "provider", label: "外部登录", amr: ["fed"] },
	{
		key: "totp",
		label: "两步验证",
		failure: "两步验证码错误",
		locked: "两步验证",
	},
	{ key: "recovery_code", label: "恢复码", failure: "恢复码错误" },
] as const satisfies readonly LoginMethodRow[];

const byKey = new Map<string, LoginMethodRow>(
	loginMethods.map((m) => [m.key, m]),
);

const byAmr = new Map<string, string>();
for (const m of loginMethods) {
	if ("amr" in m) {
		for (const a of m.amr) byAmr.set(a, m.label);
	}
}

// appLoginMethods are the methods an Application can restrict itself to, in
// the order the 登录方式 checkboxes show them.
export const appLoginMethods: readonly (readonly [LoginMethod, string])[] =
	loginMethods.filter((m) => "app" in m).map((m) => [m.key, m.label] as const);

export const loginMethodLabel = (method: string) =>
	byKey.get(method)?.label ?? method;

export const loginFailure = (method: string) =>
	byKey.get(method)?.failure ?? method;

export const loginLocked = (method: string) => byKey.get(method)?.locked ?? "";

export const amrLabel = (amr: string) => byAmr.get(amr) ?? "";

// identifierLabel is what the hosted page's first step asks for, as
// internal/login/login.go builds it: the code kinds with a Channel, then
// 用户名 when password login is on. The 登录体验 preview shows it.
export const identifierLabel = (
	kinds: readonly ("phone" | "email")[],
	passwordOn: boolean,
) => {
	const labels = kinds.map((k) => kindName[k]);
	const codes =
		labels.length === 2 ? `${labels[0]}或${labels[1]}` : (labels[0] ?? "");
	if (!passwordOn) {
		return codes;
	}
	return codes
		? `${labels.join("、")}或${kindName.username}`
		: kindName.username;
};
