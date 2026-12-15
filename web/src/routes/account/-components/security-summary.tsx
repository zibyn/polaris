import { useSuspenseQuery } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { buttonVariants } from "#/components/ui/button";
import { CardFooter } from "#/components/ui/card";
import { accountPasskeysQuery } from "#/lib/account-queries";
import type { AccountMe } from "#/lib/api-types";

// SecuritySummary counts what keeps the account safe: a phone number or
// email to get back in by, 两步验证, and a Passkey while the instance
// offers them. It points at the first one missing.
export function SecuritySummary({ me }: { me: AccountMe }) {
	const passkeys = useSuspenseQuery(accountPasskeysQuery).data.passkeys;
	const checks = [
		{
			ok: me.identifiers.some((i) => i.kind !== "username"),
			todo: "绑定手机号或邮箱",
			href: "#methods",
		},
		{ ok: me.twoFactor.enabled, todo: "开启两步验证", href: "#passkeys" },
		...(me.passkeyLogin
			? [{ ok: passkeys.length > 0, todo: "添加 Passkey", href: "#passkeys" }]
			: []),
	];
	const met = checks.filter((c) => c.ok).length;
	const next = checks.find((c) => !c.ok);
	return (
		<CardFooter className="gap-3">
			{next ? (
				<ShieldAlert className="size-5 shrink-0 text-warning-foreground" />
			) : (
				<ShieldCheck className="size-5 shrink-0 text-success" />
			)}
			<div className="min-w-0 flex-1">
				<p className="font-medium">
					账号安全：{next ? "待加强" : "良好"}
					<span className="ml-2 font-normal text-muted-foreground tabular-nums">
						{met} / {checks.length}
					</span>
				</p>
				{next && (
					<p className="text-muted-foreground">
						{next.todo}后，你的账号更难被盗用。
					</p>
				)}
			</div>
			{next && (
				<a href={next.href} className={buttonVariants({ size: "sm" })}>
					{next.todo}
				</a>
			)}
		</CardFooter>
	);
}
