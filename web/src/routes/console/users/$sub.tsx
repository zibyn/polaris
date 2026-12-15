import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import {
	createFileRoute,
	Link,
	notFound,
	stripSearchParams,
	useParams,
} from "@tanstack/react-router";
import type { ReactNode } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { IdLine, Section } from "#/components/section";
import { Badge } from "#/components/ui/badge";
import { Button } from "#/components/ui/button";
import { TabsContent } from "#/components/ui/tabs";
import { UserAvatar } from "#/components/user-avatar";
import { APIError } from "#/lib/console-api";
import { formatDate } from "#/lib/format";
import {
	rolesQuery,
	userExternalIdentitiesQuery,
	userPasskeysQuery,
	userQuery,
	userSessionsQuery,
} from "#/lib/queries";
import { tabSearch } from "#/lib/tabs";
import { managementAPI, primaryIdentifier } from "#/lib/users";
import { type Header, useCan } from "#/routes/console/route";
import { DeleteUser } from "./-components/delete-user";
import { ExternalIdentities } from "./-components/external-identities";
import { IdentifiersSection } from "./-components/identifiers-section";
import { Invite } from "./-components/invite";
import { Passkeys } from "./-components/passkeys";
import { ProfileInfo } from "./-components/profile-info";
import { RoleAssignment } from "./-components/role-assignment";
import { Sessions } from "./-components/sessions";
import { TwoFactorSection } from "./-components/two-factor-section";
import { useUserAction } from "./-components/user-action";

const tabKeys = ["profile", "security", "roles"] as const;
const tabLabels: Record<(typeof tabKeys)[number], string> = {
	profile: "资料",
	security: "登录与安全",
	roles: "角色",
};
const tabs = tabKeys.map((key) => [key, tabLabels[key]] as const);
const defaults = { tab: tabKeys[0] } as const;
const search = tabSearch(tabKeys);

export const Route = createFileRoute("/console/users/$sub")({
	staticData: { crumb: UserName, useHeader },
	validateSearch: search,
	search: { middlewares: [stripSearchParams(defaults)] },
	loader: ({ context: { queryClient }, params: { sub } }) =>
		Promise.all([
			queryClient.ensureQueryData(userQuery(sub)),
			queryClient.ensureQueryData(userSessionsQuery(sub)),
			queryClient.ensureQueryData(userPasskeysQuery(sub)),
			queryClient.ensureQueryData(userExternalIdentitiesQuery(sub)),
			queryClient.ensureQueryData(rolesQuery),
		]).catch((e) => {
			throw e instanceof APIError && e.status === 404 ? notFound() : e;
		}),
	notFoundComponent: () => (
		<p className="text-sm">
			用户不存在或已被删除。
			<Link to="/console/users" className="underline">
				返回用户列表
			</Link>
		</p>
	),
	component: UserPage,
});

// UserName is the User's crumb: their primary Identifier, kept current by
// the query.
function UserName(): ReactNode {
	const { sub } = useParams({ from: "/console/users/$sub" });
	const u = useQuery(userQuery(sub)).data;
	return u && (primaryIdentifier(u.identifiers) ?? "未绑定登录标识");
}

// useUser is what the header and the page both read: the User, what the
// admin may do to them, and the actions they share. The header draws in
// the layout, around the page's loading and errors, so it doesn't suspend.
function useUser() {
	const { sub } = useParams({ from: "/console/users/$sub" });
	const user = useQuery(userQuery(sub));
	const can = useCan();
	const act = useUserAction(sub);
	const u = user.data;
	// Acting on an admin takes admin-roles:assign too.
	const writable =
		!!u &&
		can("users:write") &&
		(can("admin-roles:assign") ||
			!u.roles.some((r) => r.api === managementAPI));
	return { user, can, act, writable };
}

function useHeader(): Header | null {
	const { user, can, act, writable } = useUser();
	const u = user.data;
	if (user.error || !u) {
		return null;
	}
	const name = primaryIdentifier(u.identifiers);
	const who = name ? `用户 ${name}` : "该用户";
	return {
		title: (
			<>
				<UserAvatar name={u.nickname ?? name} picture={u.picture} size="lg" />
				{name ?? "未绑定登录标识"}
			</>
		),
		badges: u.disabledAt ? (
			<Badge variant="destructive">已禁用 · {formatDate(u.disabledAt)}</Badge>
		) : u.pending ? (
			<Badge variant="warning">待激活</Badge>
		) : (
			<Badge variant="success">已激活</Badge>
		),
		ids: (
			<>
				<IdLine label="用户 ID" value={u.sub} />
				<span className="text-[13px] text-muted-foreground">
					注册于 {formatDate(u.createdAt)}
				</span>
			</>
		),
		// 待激活 is what an admin needs told: the account signs in, but no
		// token comes of it until the User sets a password of their own.
		description: u.pending && "用户设置密码前，登录后无法获取令牌。",
		tabs,
		actions: (
			<>
				{can("audit:read") && (
					<Link
						to="/console/audit"
						search={{ sub: u.sub, q: name ?? u.sub }}
						className="mr-2 whitespace-nowrap rounded-sm text-primary-ink text-sm hover:underline"
					>
						查看审计记录
					</Link>
				)}
				{writable &&
					(u.disabledAt ? (
						<Button
							variant="outline"
							disabled={act.isPending}
							onClick={() =>
								act.mutate({
									method: "POST",
									path: "/enable",
									what: "恢复用户失败",
								})
							}
						>
							恢复
						</Button>
					) : (
						<ConfirmDialog
							trigger={
								<Button variant="outline" disabled={act.isPending}>
									禁用
								</Button>
							}
							title={`禁用${who}？`}
							action="禁用用户"
							onConfirm={() =>
								act.mutate({
									method: "POST",
									path: "/disable",
									what: "禁用用户失败",
								})
							}
						>
							禁用后用户无法登录，已有会话立即下线。
						</ConfirmDialog>
					))}
				{writable && (
					<DeleteUser
						who={who}
						disabled={act.isPending}
						onConfirm={() =>
							act.mutate({
								method: "DELETE",
								path: "",
								what: "删除用户失败",
								leave: true,
							})
						}
					/>
				)}
			</>
		),
	};
}

function UserPage() {
	const { act, writable } = useUser();
	const { sub } = Route.useParams();
	const u = useSuspenseQuery(userQuery(sub)).data;
	const name = primaryIdentifier(u.identifiers);
	return (
		<>
			<TabsContent value="profile" className="max-w-3xl space-y-4">
				<ProfileInfo user={u} writable={writable} act={act} />
				<IdentifiersSection user={u} writable={writable} />
				<Section title="注册邀请">
					<Invite
						sub={u.sub}
						who={name}
						invite={u.invite}
						email={u.identifiers.find((i) => i.kind === "email")?.value}
						writable={writable}
					/>
				</Section>
			</TabsContent>
			<TabsContent value="security" className="max-w-3xl space-y-4">
				<Section title="已绑定的外部账号">
					<ExternalIdentities sub={u.sub} who={name} writable={writable} />
				</Section>
				<TwoFactorSection user={u} who={name} writable={writable} act={act} />
				<Section title="Passkey">
					<Passkeys sub={u.sub} who={name} writable={writable} />
				</Section>
				<Sessions sub={u.sub} writable={writable} />
			</TabsContent>
			<TabsContent value="roles" className="max-w-3xl">
				<RoleAssignment user={u} />
			</TabsContent>
		</>
	);
}
