import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { DangerZone } from "#/components/section";
import { Star } from "#/components/star";
import { Button, buttonVariants } from "#/components/ui/button";
import {
	Card,
	CardAction,
	CardDescription,
	CardHeader,
	CardTitle,
} from "#/components/ui/card";
import { UserAvatar } from "#/components/user-avatar";
import { providerReturn } from "#/lib/account";
import { logout } from "#/lib/account-api";
import {
	accountBrandQuery,
	accountLoginsQuery,
	accountMeQuery,
	accountPasskeysQuery,
	accountSessionsQuery,
	invalidateAccountMe,
} from "#/lib/account-queries";
import { formatDate } from "#/lib/format";
import { primaryIdentifier } from "#/lib/users";
import { DataPrivacy } from "./-components/data-privacy";
import { DeleteAccount } from "./-components/delete-account";
import type { Guard } from "./-components/guard";
import { LoginMethods } from "./-components/login-methods";
import { ProfileSection } from "./-components/profile-section";
import { Reauth } from "./-components/reauth";
import { RecentLogins } from "./-components/recent-logins";
import { Security } from "./-components/security";
import { SecuritySummary } from "./-components/security-summary";
import { Sessions } from "./-components/sessions";
import { Toc } from "./-components/toc";

export const Route = createFileRoute("/account/")({
	loader: ({ context }) =>
		context.queryClient
			.ensureQueryData(accountPasskeysQuery)
			.then(() =>
				Promise.all([
					context.queryClient.ensureQueryData(accountSessionsQuery),
					context.queryClient.ensureQueryData(accountLoginsQuery),
					context.queryClient.ensureQueryData(accountBrandQuery),
				]),
			),
	component: Account,
});

function Account() {
	// The page's own data: bindings and passwords change it in place.
	const user = useSuspenseQuery(accountMeQuery).data;
	const brand = useSuspenseQuery(accountBrandQuery).data;
	// On the root, so dialogs, portalled to body, take the colour too.
	useEffect(() => {
		const root = document.documentElement.style;
		for (const [k, v] of Object.entries(brand.palette ?? {})) {
			root.setProperty(k, v);
		}
		return () => {
			for (const k of Object.keys(brand.palette ?? {})) root.removeProperty(k);
		};
	}, [brand.palette]);
	const queryClient = useQueryClient();
	const [pending, setPending] = useState<(() => void) | null>(null);
	const [deleted, setDeleted] = useState(false);
	// Back from a Provider: say how it went, once.
	useEffect(() => {
		const back = providerReturn(
			location.search,
			(id) => user.providers.find((p) => p.id === id)?.name ?? id,
		);
		if (!back) return;
		history.replaceState(null, "", location.pathname);
		if ("error" in back) toast.error(back.error);
		else toast.success(back.success);
	}, [user.providers]);

	if (deleted) {
		return (
			<main className="flex min-h-svh flex-col items-center justify-center gap-2 bg-canvas px-4 text-center">
				<h1 className="font-semibold text-2xl">账号已注销</h1>
				<p className="text-muted-foreground text-sm">
					你的数据已全部删除。再次用同一手机号或邮箱登录将创建新账号。
				</p>
			</main>
		);
	}
	const guard: Guard = (action) => {
		if (new Date(user.recentAuthUntil).getTime() - 5_000 > Date.now()) {
			action();
		} else {
			setPending(() => action);
		}
	};
	const main = primaryIdentifier(user.identifiers);

	return (
		<div className="min-h-svh bg-muted/40 text-sm">
			<header className="sticky top-0 z-10 border-b bg-background">
				<div className="mx-auto flex h-14 max-w-5xl items-center gap-2 px-4 font-medium">
					{/* As on the hosted pages: a brand's Logo, if any, replaces the mark. */}
					{brand.logo ? (
						<img src={brand.logo} alt="" className="size-6 object-contain" />
					) : (
						!(brand.name || brand.color) && (
							<span className="flex size-6 items-center justify-center rounded-md bg-primary text-primary-foreground">
								<Star className="size-3.5" />
							</span>
						)
					)}
					{brand.name || "Polaris"}
					<span className="text-muted-foreground">账号中心</span>
					<div className="ml-auto flex items-center gap-1">
						{brand.back && (
							<a
								href={brand.back.url}
								className={buttonVariants({ variant: "ghost", size: "sm" })}
							>
								返回 {brand.back.name}
							</a>
						)}
						{/* Admins come here from the console's menu; this is the way back. */}
						{user.admin && (
							<Link
								to="/console"
								className={buttonVariants({ variant: "ghost", size: "sm" })}
							>
								返回管理端
							</Link>
						)}
					</div>
				</div>
			</header>
			<div className="mx-auto grid max-w-5xl items-start gap-6 p-4 md:p-6 lg:grid-cols-[12rem_minmax(0,1fr)] lg:gap-8">
				<Toc />
				<main className="min-w-0 space-y-4">
					<Card>
						<CardHeader>
							<div className="flex items-center gap-4">
								<UserAvatar
									name={user.nickname ?? main}
									picture={user.picture}
									size="lg"
								/>
								<div className="min-w-0">
									<CardTitle className="truncate text-xl">
										<h1>{user.nickname ?? main ?? user.sub}</h1>
									</CardTitle>
									<CardDescription>
										注册于 {formatDate(user.createdAt)}
									</CardDescription>
								</div>
							</div>
							<CardAction>
								<Button variant="outline" onClick={logout}>
									退出登录
								</Button>
							</CardAction>
						</CardHeader>
						<SecuritySummary me={user} />
					</Card>
					<ProfileSection me={user} />
					<LoginMethods me={user} guard={guard} />
					<Security me={user} guard={guard} />
					<Sessions />
					<RecentLogins />
					<DataPrivacy sub={user.sub} guard={guard} />
					<DangerZone title="危险操作">
						<DeleteAccount guard={guard} onDeleted={() => setDeleted(true)} />
					</DangerZone>
				</main>
			</div>
			<Reauth
				me={user}
				open={pending !== null}
				onClose={() => setPending(null)}
				onDone={async () => {
					await invalidateAccountMe(queryClient);
					const action = pending;
					setPending(null);
					action?.();
				}}
			/>
		</div>
	);
}
