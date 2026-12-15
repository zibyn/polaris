// Base form rules shared by the console and the account center, aligned with
// the server's own checks (internal/identity ParseIdentifier/CheckUsername
// and password length, internal/profile text limits). Pure TypeScript:
// tested with node --test. Scenarios only override the message.
import { z } from "zod";

const phoneRE = /^(?:\+?86)?1[3-9]\d{9}$/;
const emailRE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

export const phone = (message = "请输入 +86 手机号") =>
	z
		.string()
		.trim()
		.refine((v) => phoneRE.test(v.replace(/[\s-]/g, "")), message);

export const email = (message = "请输入有效的邮箱") =>
	z.string().trim().max(254, message).regex(emailRE, message);

export const name = ({
	required = "请输入名称。",
	tooLong = "名称不能超过 64 个字符。",
	allowEmpty = false,
}: {
	required?: string;
	tooLong?: string;
	allowEmpty?: boolean;
} = {}) =>
	z
		.string()
		.trim()
		.refine((v) => allowEmpty || v.length > 0, required)
		.refine((v) => [...v].length <= 64, tooLong);

export const password = (message = "密码至少 8 位") =>
	z.string().refine((v) => [...v].length >= 8, message);
