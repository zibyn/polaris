import assert from "node:assert/strict";
import { test } from "node:test";
import { email, name, password, phone } from "./validation.ts";

// fieldErrors is what a form shows under each field.
const fieldErrors = (r: {
	error?: { issues: { path: PropertyKey[]; message: string }[] };
}) =>
	Object.fromEntries(
		(r.error?.issues ?? []).map((i) => [i.path.join("."), i.message]),
	);

test("a phone number is a mainland mobile, +86 optional, spaces and dashes ignored", () => {
	for (const value of [
		"13800000001",
		"+86 138-0000-0001",
		"8613800000001",
		" 13800000001 ",
	]) {
		assert.equal(phone().safeParse(value).success, true, value);
	}
	for (const value of [
		"",
		"12800000001",
		"+447700900123",
		"1380000000",
		"138000000011",
	]) {
		assert.deepEqual(fieldErrors(phone().safeParse(value)), {
			"": "请输入 +86 手机号",
		});
	}
	assert.deepEqual(fieldErrors(phone("请输入有效的手机号。").safeParse("")), {
		"": "请输入有效的手机号。",
	});
});

test("an email looks like one, trimmed, at most 254 characters", () => {
	for (const value of ["a@x.com", " A@X.COM ", `${"a".repeat(64)}@x.com`]) {
		assert.equal(email().safeParse(value).success, true, value);
	}
	for (const value of ["", "a@x", "a b@x.com", `${"a".repeat(250)}@x.com`]) {
		assert.deepEqual(fieldErrors(email().safeParse(value)), {
			"": "请输入有效的邮箱",
		});
	}
	assert.deepEqual(fieldErrors(email("请输入有效的邮箱。").safeParse("a@x")), {
		"": "请输入有效的邮箱。",
	});
});

test("a name is trimmed, 1 to 64 characters", () => {
	assert.equal(name().safeParse("星选商城").success, true);
	assert.equal(name().safeParse("a".repeat(64)).success, true);
	assert.equal(name().safeParse("😀".repeat(64)).success, true);
	assert.deepEqual(fieldErrors(name().safeParse(" ")), {
		"": "请输入名称。",
	});
	assert.deepEqual(fieldErrors(name().safeParse("a".repeat(65))), {
		"": "名称不能超过 64 个字符。",
	});
	assert.deepEqual(fieldErrors(name().safeParse("😀".repeat(65))), {
		"": "名称不能超过 64 个字符。",
	});
	assert.deepEqual(
		fieldErrors(
			name({ required: "必填", tooLong: "太长" }).safeParse("a".repeat(65)),
		),
		{ "": "太长" },
	);
});

test("a name may allow empty, still trimmed and capped", () => {
	assert.equal(name({ allowEmpty: true }).safeParse("").success, true);
	assert.equal(name({ allowEmpty: true }).safeParse("   ").success, true);
	assert.deepEqual(
		fieldErrors(
			name({
				allowEmpty: true,
				tooLong: "品牌名不能超过 64 个字符。",
			}).safeParse("a".repeat(65)),
		),
		{ "": "品牌名不能超过 64 个字符。" },
	);
});

test("a password has at least 8 characters, counted as the server counts them", () => {
	assert.equal(password().safeParse("12345678").success, true);
	assert.equal(password().safeParse("密码123456").success, true);
	// The server counts runes: spaces count, and eight emoji are eight.
	assert.equal(password().safeParse(" passwd1 ").success, true);
	assert.equal(password().safeParse("😀".repeat(8)).success, true);
	assert.deepEqual(fieldErrors(password().safeParse("1234567")), {
		"": "密码至少 8 位",
	});
	assert.deepEqual(
		fieldErrors(password("密码至少 8 位。").safeParse("1234567")),
		{ "": "密码至少 8 位。" },
	);
});
