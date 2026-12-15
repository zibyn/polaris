import { ConfirmDialog } from "#/components/confirm-dialog";
import { ItemList, PropRow } from "#/components/item-list";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import type { UserDetail } from "#/lib/api-types";
import type { UserAction } from "./user-action";

export function TwoFactorSection({
	user: u,
	who,
	writable,
	act,
}: {
	user: UserDetail;
	who?: string;
	writable: boolean;
	act: UserAction;
}) {
	return (
		<Section title="两步验证">
			<ItemList>
				<PropRow
					label="状态"
					actions={
						writable &&
						u.twoFactor && (
							<ConfirmDialog
								trigger={
									<Button size="sm" variant="ghost" disabled={act.isPending}>
										重置两步验证
									</Button>
								}
								title={`重置${who ? `用户 ${who} ` : "该用户"}的两步验证？`}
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
				<PropRow label="短信验证">{u.smsFactor ? "已添加" : "未添加"}</PropRow>
				<PropRow label="邮箱验证">
					{u.emailFactor ? "已添加" : "未添加"}
				</PropRow>
			</ItemList>
		</Section>
	);
}
