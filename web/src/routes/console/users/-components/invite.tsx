import { ConfirmDialog } from "#/components/confirm-dialog";
import { ItemList, PropRow } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import type { UserDetail } from "#/lib/api-types";
import { formatDate } from "#/lib/format";
import { PasswordLoginNotice, usePasswordLoginOff } from "./password-login";
import { useUserAction } from "./user-action";

// Invite is the User's 注册邀请 (ADR 0016): where it stands, and the three
// things an admin does about it — 发出, 重发, 撤销. 重发 is the same call as
// 发出 (a new link replaces the old one), so the state decides the label, and
// 撤销 only exists while there is a link to take back. A User with no email
// can't be invited at all, and neither can anyone while 密码登录 is off.
export function Invite({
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
		? `已发出${invite.expiresAt ? ` · ${formatDate(invite.expiresAt)} 过期` : ""}`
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
