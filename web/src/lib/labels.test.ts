import assert from "node:assert/strict";
import { test } from "node:test";
import {
	amrLabel,
	appLoginMethods,
	identifierChannel,
	identifierLabel,
	kindName,
	loginFailure,
	loginLocked,
	loginMethodLabel,
} from "./labels.ts";

test("Identifier kinds and their code channels have one set of names", () => {
	assert.deepEqual(kindName, {
		phone: "手机号",
		email: "邮箱",
		username: "用户名",
	});
	assert.deepEqual(identifierChannel, { phone: "短信", email: "邮件" });
});

test("login methods are named once for the app settings and the account center", () => {
	assert.deepEqual(appLoginMethods, [
		["sms", "短信验证码"],
		["email", "邮箱验证码"],
		["password", "密码"],
		["passkey", "Passkey"],
	]);
	assert.equal(loginMethodLabel("code"), "验证码");
	assert.equal(loginMethodLabel("provider"), "外部登录");
	assert.equal(loginMethodLabel("totp"), "两步验证");
	assert.equal(loginMethodLabel("recovery_code"), "恢复码");
	// An unknown method keeps its own name.
	assert.equal(loginMethodLabel("weird"), "weird");
});

test("failed and locked methods have one failure message each", () => {
	assert.equal(loginFailure("password"), "密码错误");
	assert.equal(loginFailure("code"), "验证码错误");
	assert.equal(loginFailure("totp"), "两步验证码错误");
	assert.equal(loginFailure("recovery_code"), "恢复码错误");
	assert.equal(loginFailure("weird"), "weird");
	assert.equal(loginLocked("password"), "密码");
	assert.equal(loginLocked("totp"), "两步验证");
	assert.equal(loginLocked("code"), "");
});

test("audit amr values are named from the same table", () => {
	assert.equal(amrLabel("pwd"), "密码");
	assert.equal(amrLabel("sms"), "验证码");
	assert.equal(amrLabel("otp"), "验证码");
	assert.equal(amrLabel("hwk"), "Passkey");
	assert.equal(amrLabel("swk"), "Passkey");
	assert.equal(amrLabel("fed"), "外部登录");
	assert.equal(amrLabel("weird"), "");
});

test("the preview asks for what the hosted page asks for", () => {
	assert.equal(
		identifierLabel(["phone", "email"], true),
		"手机号、邮箱或用户名",
	);
	assert.equal(identifierLabel(["phone"], true), "手机号或用户名");
	assert.equal(identifierLabel(["email"], false), "邮箱");
	assert.equal(identifierLabel(["phone", "email"], false), "手机号或邮箱");
	assert.equal(identifierLabel([], true), "用户名");
	assert.equal(identifierLabel([], false), "");
});
