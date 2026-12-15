// A 最近登录 row in words (docs/spec/consoles.md「账号中心」). The server
// normalizes method; this only translates it.
import type { Login } from "./api-types.ts";
import { deviceLabel } from "./device.ts";
import { loginFailure, loginLocked, loginMethodLabel } from "./labels.ts";

const time = (s: string) =>
	new Date(s).toLocaleTimeString("zh-CN", {
		hour: "2-digit",
		minute: "2-digit",
		hour12: false,
	});

export function loginLine(l: Login): {
	result: string;
	what: string;
	device: string;
} {
	const device = [deviceLabel(l.userAgent), l.ip].filter(Boolean).join(" · ");
	const method = l.method ?? "";
	switch (l.result) {
		case "succeeded":
			return {
				result: "成功",
				what: loginMethodLabel(method) + (l.twoFactor ? " + 两步验证" : ""),
				device,
			};
		case "failed":
			return { result: "失败", what: loginFailure(method), device };
		case "locked":
			return {
				result: "已锁定",
				what:
					loginLocked(method) +
					(l.lockedUntil
						? `多次失败后已锁定到 ${time(l.lockedUntil)}`
						: "多次失败后已锁定"),
				device,
			};
	}
}
