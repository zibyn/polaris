import { useSuspenseQuery } from "@tanstack/react-query";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { ItemList } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import { formatDate } from "#/lib/format";
import { userExternalIdentitiesQuery } from "#/lib/queries";
import { useUserAction } from "./user-action";

// ExternalIdentities lists the accounts at Providers the User signs in
// with. Unbinding is for a User who lost one (an Apple ID, say); it can't
// take their last way to sign in.
export function ExternalIdentities({
	sub,
	who,
	writable,
}: {
	sub: string;
	who?: string;
	writable: boolean;
}) {
	const act = useUserAction(sub);
	const list = useSuspenseQuery(userExternalIdentitiesQuery(sub)).data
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
							{`绑定于 ${formatDate(e.createdAt)}${e.enabled ? "" : " · 已停用"}`}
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
