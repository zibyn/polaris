import { revalidateLogic, useForm } from "@tanstack/react-form";
import {
	queryOptions,
	useIsMutating,
	useMutation,
	useQuery,
	useQueryClient,
	useSuspenseQuery,
} from "@tanstack/react-query";
import {
	createFileRoute,
	Link,
	notFound,
	stripSearchParams,
	useNavigate,
	useParams,
} from "@tanstack/react-router";
import { type ReactNode, useState } from "react";
import { toast } from "sonner";
import { z } from "zod";
import { FormError, FormField, failed, saved } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import {
	EditProfileDetails,
	ProfileDetails,
} from "#/components/profile-details";
import { Badge } from "#/components/ui/badge";
import { Button } from "#/components/ui/button";
import { Checkbox } from "#/components/ui/checkbox";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import {
	Empty,
	EmptyContent,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "#/components/ui/empty";
import {
	Field,
	FieldGroup,
	FieldLabel,
	FieldLegend,
	FieldSet,
} from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import { Label } from "#/components/ui/label";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "#/components/ui/select";
import { TabsContent } from "#/components/ui/tabs";
import { UserAvatar } from "#/components/user-avatar";
import { nicknameSchema } from "#/lib/account";
import type {
	Identifier,
	ManagementExternalIdentity,
	ManagementSession,
	RoleInfo,
	UserDetail,
} from "#/lib/api-types";
import { granted, toggled } from "#/lib/apis";
import { APIError, api } from "#/lib/console-api";
import { deviceLabel } from "#/lib/device";
import type { Passkey } from "#/lib/passkey";
import { applicationsQuery, invalidateUser } from "#/lib/queries";
import {
	identifierKinds,
	kindName,
	managementAPI,
	primaryIdentifier,
} from "#/lib/users";
import { ConfirmDialog } from "#/routes/console/-components/confirm-dialog";
import { FormSheet } from "#/routes/console/-components/form-sheet";
import { IdLine, Section } from "#/routes/console/-components/section";
import { apisQuery } from "#/routes/console/apis/index";
import { type Header, useCan } from "#/routes/console/route";
import { date, rolesQuery } from "#/routes/console/users/index";
import {
	PasswordLoginNotice,
	usePasswordLoginOff,
} from "./-components/password-login";

const defaults = { tab: "profile" } as const;
const search = z.object({
	tab: z
		.enum(["profile", "security", "roles"])
		.default(defaults.tab)
		.catch(defaults.tab),
});

export const Route = createFileRoute("/console/users/$sub")({
	staticData: { crumb: UserName, useHeader },
	validateSearch: search,
	search: { middlewares: [stripSearchParams(defaults)] },
	loader: ({ context: { queryClient }, params: { sub } }) =>
		Promise.all([
			queryClient.ensureQueryData(userQuery(sub)),
			queryClient.ensureQueryData(sessionsQuery(sub)),
			queryClient.ensureQueryData(passkeysQuery(sub)),
			queryClient.ensureQueryData(externalIdentitiesQuery(sub)),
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

const userQuery = (sub: string) =>
	queryOptions({
		queryKey: ["user", sub],
		queryFn: () => api<UserDetail>(`/users/${encodeURIComponent(sub)}`),
	});

const sessionsQuery = (sub: string) =>
	queryOptions({
		queryKey: ["sessions", sub],
		queryFn: () =>
			api<{ sessions: ManagementSession[] }>(
				`/users/${encodeURIComponent(sub)}/sessions`,
			),
	});

const passkeysQuery = (sub: string) =>
	queryOptions({
		queryKey: ["passkeys", sub],
		queryFn: () =>
			api<{ passkeys: Passkey[] }>(
				`/users/${encodeURIComponent(sub)}/passkeys`,
			),
	});

const externalIdentitiesQuery = (sub: string) =>
	queryOptions({
		queryKey: ["external-identities", sub],
		queryFn: () =>
			api<{ externalIdentities: ManagementExternalIdentity[] }>(
				`/users/${encodeURIComponent(sub)}/external-identities`,
			),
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
			<Badge variant="destructive">已禁用 · {date(u.disabledAt)}</Badge>
		) : u.pending ? (
			<Badge variant="warning">待激活</Badge>
		) : (
			<Badge variant="success">已激活</Badge>
		),
		ids: (
			<>
				<IdLine label="用户 ID" value={u.sub} />
				<span className="text-[13px] text-muted-foreground">
					注册于 {date(u.createdAt)}
				</span>
			</>
		),
		// 待激活 is what an admin needs told: the account signs in, but no
		// token comes of it until the User sets a password of their own.
		description: u.pending && "用户设置密码前，登录后无法获取令牌。",
		tabs: [
			["profile", "资料"],
			["security", "登录与安全"],
			["roles", "角色"],
		],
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
	const [changing, setChanging] = useState<Identifier["kind"] | null>(null);
	const [renaming, setRenaming] = useState(false);
	const [editingDetails, setEditingDetails] = useState(false);
	const client = useQueryClient();
	return (
		<>
			<TabsContent value="profile" className="max-w-3xl space-y-4">
				<Section title="个人资料">
					<ItemList>
						<PropRow
							label="昵称"
							actions={
								writable && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() => setRenaming(true)}
									>
										修改
									</Button>
								)
							}
						>
							{u.nickname ?? (
								<span className="text-muted-foreground">未设置</span>
							)}
						</PropRow>
						<PropRow
							label="头像"
							actions={
								writable &&
								u.picture && (
									<ConfirmDialog
										trigger={
											<Button
												size="sm"
												variant="ghost"
												disabled={act.isPending}
											>
												移除
											</Button>
										}
										title="移除头像？"
										action="移除头像"
										onConfirm={() =>
											act.mutate({
												method: "DELETE",
												path: "/avatar",
												what: "移除头像失败",
											})
										}
									>
										头像将从所有应用中移除，用户可重新上传。
									</ConfirmDialog>
								)
							}
						>
							{u.picture ? (
								<UserAvatar picture={u.picture} name={u.nickname ?? name} />
							) : (
								<span className="text-muted-foreground">未上传</span>
							)}
						</PropRow>
						<PropRow
							label="详细资料"
							actions={
								writable && (
									<Button
										size="sm"
										variant="ghost"
										onClick={() => setEditingDetails(true)}
									>
										修改
									</Button>
								)
							}
						>
							<ProfileDetails p={u} />
						</PropRow>
					</ItemList>
				</Section>
				{editingDetails && (
					<EditProfileDetails
						p={u}
						save={(body) =>
							api(`/users/${encodeURIComponent(u.sub)}/profile`, {
								method: "PATCH",
								body,
							})
						}
						onSaved={async () => {
							await invalidateUser(client, u.sub);
							saved();
						}}
						onClose={() => setEditingDetails(false)}
					/>
				)}
				{renaming && (
					<EditNickname
						sub={u.sub}
						current={u.nickname ?? ""}
						onClose={() => setRenaming(false)}
					/>
				)}
				<Section title="登录标识与密码">
					<ItemList>
						{identifierKinds.map((kind) => {
							const value = u.identifiers.find((i) => i.kind === kind)?.value;
							return (
								<PropRow
									key={kind}
									label={kindName[kind]}
									actions={
										writable && (
											<Button
												size="sm"
												variant="ghost"
												onClick={() => setChanging(kind)}
											>
												{value ? "更换" : "绑定"}
											</Button>
										)
									}
								>
									{value ?? (
										<span className="text-muted-foreground">未绑定</span>
									)}
								</PropRow>
							);
						})}
						<PropRow label="密码">
							{u.hasPassword ? "已设置" : "未设置"}
						</PropRow>
					</ItemList>
				</Section>
				{changing && (
					<ChangeIdentifier
						sub={u.sub}
						kind={changing}
						current={u.identifiers.find((i) => i.kind === changing)?.value}
						onClose={() => setChanging(null)}
					/>
				)}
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
				<Section title="两步验证">
					<ItemList>
						<PropRow
							label="状态"
							actions={
								writable &&
								u.twoFactor && (
									<ConfirmDialog
										trigger={
											<Button
												size="sm"
												variant="ghost"
												disabled={act.isPending}
											>
												重置两步验证
											</Button>
										}
										title={`重置${name ? `用户 ${name} ` : "该用户"}的两步验证？`}
										action="重置两步验证"
										onConfirm={() =>
											act.mutate({
												method: "DELETE",
												path: "/2fa",
												what: "重置两步验证失败",
											})
										}
									>
										将关闭两步验证，清除用户的验证器、全部恢复码和短信、邮箱验证；Passkey
										保留，已登录的设备不会下线。请先线下核实用户身份。
									</ConfirmDialog>
								)
							}
						>
							{u.twoFactor ? "已开启" : "未开启"}
						</PropRow>
						<PropRow label="短信验证">
							{u.smsFactor ? "已添加" : "未添加"}
						</PropRow>
						<PropRow label="邮箱验证">
							{u.emailFactor ? "已添加" : "未添加"}
						</PropRow>
					</ItemList>
				</Section>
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

// DeleteUser confirms deleting a User; when an Application gets user
// deletion notifications, it says so (spec 依赖提示 #13).
function DeleteUser({
	who,
	disabled,
	onConfirm,
}: {
	who: string;
	disabled: boolean;
	onConfirm: () => void;
}) {
	const can = useCan();
	const apps = useQuery({
		...applicationsQuery,
		enabled: can("applications:read"),
	});
	const notifies = apps.data?.applications.some((a) => a.webhookUrl);
	return (
		<ConfirmDialog
			trigger={
				<Button variant="destructive" disabled={disabled || apps.isLoading}>
					删除
				</Button>
			}
			title={`删除${who}？`}
			action="删除用户"
			onConfirm={onConfirm}
		>
			将永久删除该用户的全部数据。此操作无法撤销。
			{notifies && "已配置用户删除通知的应用会收到通知。"}
		</ConfirmDialog>
	);
}

// ChangeIdentifier sets or replaces a phone number, email or username. What
// an Identifier may be — normalising, uniqueness — is the server's call in
// its own words, as with 创建用户, so only emptiness is checked here.
function ChangeIdentifier({
	sub,
	kind,
	current,
	onClose,
}: {
	sub: string;
	kind: Identifier["kind"];
	current?: string;
	onClose: () => void;
}) {
	const client = useQueryClient();
	const save = useMutation({
		mutationFn: (value: string) =>
			api(`/users/${encodeURIComponent(sub)}/identifiers/${kind}`, {
				method: "PUT",
				body: { value },
			}),
		onSuccess: async () => {
			await invalidateUser(client, sub);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { value: "" },
		validationLogic: revalidateLogic(),
		validators: {
			onDynamic: z.object({
				value: z.string().trim().min(1, `请输入${kindName[kind]}。`),
			}),
		},
		onSubmit: ({ value }) => save.mutate(value.value.trim()),
	});
	const what = kindName[kind];
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>{current ? `更换${what}` : `绑定${what}`}</DialogTitle>
				<DialogDescription>
					{current
						? `当前为 ${current}。保存后原${what}不能再用于登录。`
						: `绑定后可用于登录，视为已验证。`}
				</DialogDescription>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<FieldGroup className="gap-3">
						<form.Field name="value">
							{(field) => (
								<FormField field={field} label={current ? `新${what}` : what}>
									{(control) => (
										<Input
											{...control}
											type={
												kind === "phone"
													? "tel"
													: kind === "email"
														? "email"
														: "text"
											}
											autoComplete="off"
											placeholder={
												kind === "phone"
													? "+86 手机号"
													: kind === "email"
														? "邮箱"
														: "用户名"
											}
										/>
									)}
								</FormField>
							)}
						</form.Field>
					</FieldGroup>
					<FormError error={save.error} />
					<div className="flex justify-end gap-2">
						<Button type="button" variant="outline" onClick={onClose}>
							取消
						</Button>
						<Button type="submit" disabled={save.isPending}>
							保存
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}

function EditNickname({
	sub,
	current,
	onClose,
}: {
	sub: string;
	current: string;
	onClose: () => void;
}) {
	const client = useQueryClient();
	const save = useMutation({
		mutationFn: (nickname: string) =>
			api(`/users/${encodeURIComponent(sub)}/profile`, {
				method: "PATCH",
				body: { nickname },
			}),
		onSuccess: async () => {
			await invalidateUser(client, sub);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { nickname: current },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: nicknameSchema },
		onSubmit: ({ value }) => save.mutate(value.nickname.trim()),
	});
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>修改昵称</DialogTitle>
				<DialogDescription>留空即清除昵称。</DialogDescription>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<form.Field name="nickname">
						{(field) => (
							<FormField field={field} label="昵称">
								{(control) => (
									<Input {...control} autoComplete="off" maxLength={64} />
								)}
							</FormField>
						)}
					</form.Field>
					<FormError error={save.error} />
					<div className="flex justify-end gap-2">
						<Button type="button" variant="outline" onClick={onClose}>
							取消
						</Button>
						<Button type="submit" disabled={save.isPending}>
							保存
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}

// useUserAction calls a users:write operation on sub (path under
// /users/{sub}) and refreshes what it changes; what names it in the toast
// if it fails; leave goes back to the Users list after it. The header and the page each hold one; both see whether a
// call is running.
function useUserAction(sub: string) {
	const client = useQueryClient();
	const navigate = useNavigate();
	const mutationKey = ["user-action", sub];
	const { mutate } = useMutation({
		mutationKey,
		mutationFn: (a: {
			method: "POST" | "PUT" | "DELETE";
			path: string;
			body?: unknown;
			what: string;
			leave?: boolean;
		}) =>
			api(`/users/${encodeURIComponent(sub)}${a.path}`, {
				method: a.method,
				body: a.body,
			}),
		onSuccess: (_, a) => {
			if (a.leave) {
				navigate({ to: "/console/users" });
			}
			return invalidateUser(client, sub);
		},
		onError: (e, a) => failed(a.what)(e),
	});
	const isPending = useIsMutating({ mutationKey }) > 0;
	return { mutate, isPending };
}

// ExternalIdentities lists the accounts at Providers the User signs in
// with. Unbinding is for a User who lost one (an Apple ID, say); it can't
// take their last way to sign in.
function ExternalIdentities({
	sub,
	who,
	writable,
}: {
	sub: string;
	who?: string;
	writable: boolean;
}) {
	const act = useUserAction(sub);
	const list = useSuspenseQuery(externalIdentitiesQuery(sub)).data
		.externalIdentities;
	if (list.length === 0) {
		return <p className="text-muted-foreground text-sm">没有绑定外部账号。</p>;
	}
	return (
		<ItemList>
			{list.map((e) => (
				<Item key={e.provider} size="sm">
					<ItemContent className="min-w-0">
						<ItemTitle className="font-normal">{e.name}</ItemTitle>
						<ItemDescription className="text-[13px]">
							{`绑定于 ${date(e.createdAt)}${e.enabled ? "" : " · 已停用"}`}
						</ItemDescription>
					</ItemContent>
					{writable && (
						<ItemActions>
							<ConfirmDialog
								trigger={
									<Button size="sm" variant="ghost" disabled={act.isPending}>
										解绑
									</Button>
								}
								title={`解绑${who ? `用户 ${who} ` : "该用户"}的 ${e.name} 账号？`}
								action="解绑外部账号"
								onConfirm={() =>
									act.mutate({
										method: "DELETE",
										path: `/external-identities/${encodeURIComponent(e.provider)}`,
										what: "解绑外部账号失败",
									})
								}
							>
								解绑后用户不能再用 {e.name} 登录，并会通知 {e.name}{" "}
								撤销授权。请先线下核实用户身份。
							</ConfirmDialog>
						</ItemActions>
					)}
				</Item>
			))}
		</ItemList>
	);
}

// Invite is the User's 注册邀请 (ADR 0016): where it stands, and the three
// things an admin does about it — 发出, 重发, 撤销. 重发 is the same call as
// 发出 (a new link replaces the old one), so the state decides the label, and
// 撤销 only exists while there is a link to take back. A User with no email
// can't be invited at all, and neither can anyone while 密码登录 is off.
function Invite({
	sub,
	who,
	invite,
	email,
	writable,
}: {
	sub: string;
	who?: string;
	invite: UserDetail["invite"];
	email?: string;
	writable: boolean;
}) {
	const act = useUserAction(sub);
	const off = usePasswordLoginOff();
	const sent = invite.state === "sent";
	const them = who ? `用户 ${who} ` : "该用户";
	const status = sent
		? `已发出${invite.expiresAt ? ` · ${date(invite.expiresAt)} 过期` : ""}`
		: invite.state === "accepted"
			? "已接受"
			: "未发出";
	return (
		<>
			{off && (
				<PasswordLoginNotice detail="密码登录关闭时，无法发送或使用注册邀请。" />
			)}
			<ItemList>
				<PropRow
					label="状态"
					hint={!email && "用户未绑定邮箱，无法发送邀请。"}
					actions={
						email &&
						writable && (
							<>
								<ConfirmDialog
									trigger={
										<Button
											size="sm"
											variant="ghost"
											disabled={act.isPending || off}
										>
											{sent ? "重发" : "发出邀请"}
										</Button>
									}
									title={`${sent ? "重发" : "发出"}${them}的注册邀请？`}
									action="发出注册邀请"
									onConfirm={() =>
										act.mutate({
											method: "POST",
											path: "/invite",
											what: "发出注册邀请失败",
										})
									}
								>
									{sent
										? `将向 ${email} 发送新链接，旧链接立即失效。`
										: `将向 ${email} 发送设置密码链接，7 天内有效。`}
								</ConfirmDialog>
								{sent && (
									<ConfirmDialog
										trigger={
											<Button
												size="sm"
												variant="ghost"
												disabled={act.isPending}
											>
												撤销
											</Button>
										}
										title={`撤销${them}的注册邀请？`}
										action="撤销注册邀请"
										onConfirm={() =>
											act.mutate({
												method: "DELETE",
												path: "/invite",
												what: "撤销注册邀请失败",
											})
										}
									>
										撤销后链接立即失效，需重新发送。
									</ConfirmDialog>
								)}
							</>
						)
					}
				>
					{status}
				</PropRow>
			</ItemList>
		</>
	);
}

// Sessions is the 会话 section; 全部下线 sits in its title row.
function Sessions({ sub, writable }: { sub: string; writable: boolean }) {
	const client = useQueryClient();
	const list = useSuspenseQuery(sessionsQuery(sub)).data.sessions;
	const end = useMutation({
		mutationFn: (id: string) =>
			api(
				`/users/${encodeURIComponent(sub)}/sessions/${encodeURIComponent(id)}`,
				{ method: "DELETE" },
			),
		onSuccess: () => client.invalidateQueries({ queryKey: ["sessions", sub] }),
		onError: failed("下线会话失败"),
	});
	const active = list.filter((s) => s.active);
	// For a lost device: sign the User out everywhere in one go, rather than
	// row by row.
	const endAll = useMutation({
		mutationFn: () =>
			Promise.all(
				active.map((s) =>
					api(
						`/users/${encodeURIComponent(sub)}/sessions/${encodeURIComponent(s.id)}`,
						{ method: "DELETE" },
					),
				),
			),
		onSettled: () => client.invalidateQueries({ queryKey: ["sessions", sub] }),
		onSuccess: () => toast.success("已全部下线"),
		onError: failed("下线会话失败"),
	});
	return (
		<Section
			title="会话"
			actions={
				writable &&
				active.length > 1 && (
					<ConfirmDialog
						trigger={
							<Button size="sm" variant="outline" disabled={endAll.isPending}>
								全部下线
							</Button>
						}
						title="下线该用户的全部会话？"
						action="全部下线"
						onConfirm={() => endAll.mutate()}
					>
						用户将在所有设备上退出登录。
					</ConfirmDialog>
				)
			}
		>
			<ItemList>
				{list.map((s) => (
					<Item key={s.id} size="sm">
						<ItemContent className="min-w-0">
							<ItemTitle className="font-normal">{`${deviceLabel(s.userAgent)} · ${s.application}`}</ItemTitle>
							<ItemDescription className="text-[13px]">
								{[
									s.ip,
									s.active
										? `活跃于 ${date(s.lastSeenAt)}`
										: `已结束 ${date(s.endedAt ?? s.expiresAt)}`,
								]
									.filter(Boolean)
									.join(" · ")}
							</ItemDescription>
						</ItemContent>
						{writable && s.active && (
							<ItemActions>
								<Button
									size="sm"
									variant="ghost"
									disabled={end.isPending}
									onClick={() => end.mutate(s.id)}
								>
									下线
								</Button>
							</ItemActions>
						)}
					</Item>
				))}
			</ItemList>
			{active.length === 0 && (
				<Empty className={list.length > 0 ? "mt-3 border" : "border"}>
					<EmptyHeader>
						<EmptyTitle>没有登录中的设备</EmptyTitle>
						<EmptyDescription>该用户当前未在任何设备上登录。</EmptyDescription>
					</EmptyHeader>
				</Empty>
			)}
		</Section>
	);
}

// Passkeys lists the User's Passkeys for a lost-device report; deleting
// one is the admin's, written to the audit under their own name.
function Passkeys({
	sub,
	who,
	writable,
}: {
	sub: string;
	who?: string;
	writable: boolean;
}) {
	const client = useQueryClient();
	const list = useSuspenseQuery(passkeysQuery(sub)).data.passkeys;
	const remove = useMutation({
		mutationFn: (id: string) =>
			api(
				`/users/${encodeURIComponent(sub)}/passkeys/${encodeURIComponent(id)}`,
				{ method: "DELETE" },
			),
		onSuccess: () => client.invalidateQueries({ queryKey: ["passkeys", sub] }),
		onError: failed("删除 Passkey 失败"),
	});
	if (list.length === 0) {
		return <p className="text-muted-foreground text-sm">还没有 Passkey。</p>;
	}
	return (
		<ItemList>
			{list.map((p) => (
				<Item key={p.id} size="sm">
					<ItemContent className="min-w-0">
						<ItemTitle className="font-normal">{p.name}</ItemTitle>
						<ItemDescription className="text-[13px]">
							{`添加于 ${date(p.createdAt)} · ${p.lastUsedAt ? `最后使用 ${date(p.lastUsedAt)}` : "尚未使用"}`}
						</ItemDescription>
					</ItemContent>
					{writable && (
						<ItemActions>
							<ConfirmDialog
								trigger={
									<Button size="sm" variant="ghost" disabled={remove.isPending}>
										删除
									</Button>
								}
								title={`删除${who ? `用户 ${who} ` : "该用户"}的 Passkey ${p.name}？`}
								action="删除 Passkey"
								onConfirm={() => remove.mutate(p.id)}
							>
								删除后该 Passkey 无法再用于登录。
							</ConfirmDialog>
						</ItemActions>
					)}
				</Item>
			))}
		</ItemList>
	);
}

// useSetRoles replaces the User's Roles on one API resource.
function useSetRoles(sub: string) {
	const client = useQueryClient();
	return useMutation({
		mutationFn: (v: { api: string; roles: string[] }) =>
			api(`/users/${encodeURIComponent(sub)}/roles`, {
				method: "PUT",
				body: v,
			}),
		onSuccess: () => invalidateUser(client, sub),
	});
}

// RoleAssignment is the 角色 tab: the Roles the User holds, each taken back
// on its own; 分配角色 picks an API resource, then its Roles; and the
// Permissions they add up to. Management API Roles need admin-roles:assign.
function RoleAssignment({ user }: { user: UserDetail }) {
	const can = useCan();
	const { roles } = useSuspenseQuery(rolesQuery).data;
	// Permissions come with the API resources, behind applications:read.
	const apis = useQuery({ ...apisQuery, enabled: can("applications:read") })
		.data?.apis;
	const remove = useSetRoles(user.sub);
	const [assigning, setAssigning] = useState(false);
	const mayAssign = (apiID: string) =>
		can(apiID === managementAPI ? "admin-roles:assign" : "roles:assign");
	const heldOn = (apiID: string) =>
		user.roles.filter((r) => r.api === apiID).map((r) => r.key);
	const apiName = (apiID: string) =>
		roles.find((r) => r.api === apiID)?.apiName ?? apiID;
	const assignable = [...new Set(roles.map((r) => r.api))].filter(mayAssign);
	// Only the built-in Management API Roles: nothing of the reader's own.
	const noOwnRoles = roles.every((r) => r.api === managementAPI);
	const toAPIs = noOwnRoles && can("applications:read") && (
		<Link
			to="/console/apis"
			className="rounded-sm text-primary-ink text-sm hover:underline"
		>
			去「API 资源」添加角色
		</Link>
	);
	const assign = assignable.length > 0 && (
		<Button size="sm" onClick={() => setAssigning(true)}>
			分配角色
		</Button>
	);
	const heldAPIs = [...new Set(user.roles.map((r) => r.api))];
	return (
		<div className="space-y-4">
			<Section
				title="角色"
				intro="权限变更在 access token 过期后生效（最长 10 分钟）。"
				actions={
					user.roles.length > 0 && (
						<>
							{toAPIs}
							{assign}
						</>
					)
				}
			>
				{user.roles.length === 0 ? (
					<Empty className="border">
						<EmptyHeader>
							<EmptyTitle>没有角色</EmptyTitle>
							<EmptyDescription>用户当前没有任何权限。</EmptyDescription>
						</EmptyHeader>
						<EmptyContent>
							{can("roles:assign") ? (
								<>
									{assign}
									{toAPIs}
								</>
							) : (
								<span className="text-muted-foreground">
									需要「管理员」角色才能分配角色。
								</span>
							)}
						</EmptyContent>
					</Empty>
				) : (
					<ItemList>
						{user.roles.map((r) => (
							<Item key={`${r.api}\n${r.key}`}>
								<ItemContent>
									<ItemTitle>
										{r.name}
										<span className="font-mono font-normal text-muted-foreground text-xs">
											{r.key}
										</span>
									</ItemTitle>
									<ItemDescription className="text-xs">
										{apiName(r.api)}
									</ItemDescription>
								</ItemContent>
								{mayAssign(r.api) && (
									<ItemActions>
										<ConfirmDialog
											trigger={
												<Button
													size="sm"
													variant="ghost"
													disabled={remove.isPending}
												>
													移除
												</Button>
											}
											title={`收回角色「${r.name}」？`}
											action="收回角色"
											onConfirm={() =>
												remove.mutate(
													{
														api: r.api,
														roles: toggled(heldOn(r.api), [r.key], false),
													},
													{ onError: failed("收回角色失败") },
												)
											}
										>
											用户将失去该角色带来的权限，在「{apiName(r.api)}
											」上的其他角色不受影响。
										</ConfirmDialog>
									</ItemActions>
								)}
							</Item>
						))}
					</ItemList>
				)}
			</Section>
			{apis && heldAPIs.length > 0 && (
				<Section
					title="有效权限"
					intro="所持角色的权限并集，按 API 资源分别写入 access token 的 entitlements。"
				>
					<div className="space-y-4">
						{heldAPIs.map((apiID) => {
							const def = apis.find((a) => a.identifier === apiID);
							const keys = def ? granted(def.roles, heldOn(apiID)) : [];
							return (
								<div key={apiID} className="space-y-2">
									<p className="text-[13px] text-muted-foreground">
										{apiName(apiID)}
									</p>
									{keys.length === 0 ? (
										<p className="text-sm">所持角色没有任何权限。</p>
									) : (
										<div className="flex flex-wrap gap-1.5">
											{keys.map((k) => (
												<Badge key={k} variant="outline">
													{def?.permissions.find((p) => p.key === k)?.name}
													<span className="font-mono text-muted-foreground">
														{k}
													</span>
												</Badge>
											))}
										</div>
									)}
								</div>
							);
						})}
					</div>
				</Section>
			)}
			<FormSheet
				open={assigning}
				onOpenChange={setAssigning}
				title="分配角色"
				description="选择 API 资源，再勾选角色；该 API 资源上未勾选的角色会被收回。"
			>
				{assigning && (
					<AssignRoles
						sub={user.sub}
						apis={assignable}
						roles={roles}
						heldOn={heldOn}
						onDone={() => setAssigning(false)}
					/>
				)}
			</FormSheet>
		</div>
	);
}

// AssignRoles sets the User's Roles on one API resource at a time; switching
// API resource starts over from what they hold there.
function AssignRoles({
	sub,
	apis,
	roles,
	heldOn,
	onDone,
}: {
	sub: string;
	apis: string[];
	roles: RoleInfo[];
	heldOn: (api: string) => string[];
	onDone: () => void;
}) {
	const save = useSetRoles(sub);
	// A business API first: that's what an admin most often comes to give.
	const [apiID, setAPI] = useState(
		apis.find((a) => a !== managementAPI) ?? apis[0],
	);
	const [keys, setKeys] = useState(() => heldOn(apiID));
	const choices = roles.filter((r) => r.api === apiID);
	return (
		<div className="flex flex-col gap-5">
			<Field>
				<FieldLabel>API 资源</FieldLabel>
				<Select
					value={apiID}
					onValueChange={(v) => {
						const next = `${v ?? ""}`;
						setAPI(next);
						setKeys(heldOn(next));
						save.reset();
					}}
				>
					<SelectTrigger aria-label="API 资源">
						<SelectValue>
							{(v: string) => roles.find((r) => r.api === v)?.apiName}
						</SelectValue>
					</SelectTrigger>
					<SelectContent>
						{apis.map((a) => (
							<SelectItem key={a} value={a}>
								{roles.find((r) => r.api === a)?.apiName}
								<span className="font-mono text-muted-foreground text-xs">
									{a}
								</span>
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			</Field>
			<FieldSet>
				<FieldLegend variant="label">角色</FieldLegend>
				<div className="divide-y rounded-lg border">
					{choices.map((r) => (
						<Label key={r.key} className="flex px-3 py-2 font-normal">
							<Checkbox
								checked={keys.includes(r.key)}
								onCheckedChange={(on) => setKeys(toggled(keys, [r.key], on))}
							/>
							{r.name}
							{r.builtin && <Badge variant="secondary">内置</Badge>}
							<span className="ml-auto font-mono text-muted-foreground text-xs">
								{r.key}
							</span>
						</Label>
					))}
				</div>
			</FieldSet>
			<FormError error={save.error} />
			<div className="flex gap-2">
				<Button
					disabled={save.isPending}
					onClick={() =>
						save.mutate(
							{ api: apiID, roles: keys },
							{
								onSuccess: () => {
									saved();
									onDone();
								},
							},
						)
					}
				>
					保存
				</Button>
				<Button variant="ghost" onClick={onDone}>
					取消
				</Button>
			</div>
		</div>
	);
}
