import {
	useMutation,
	useQueryClient,
	useSuspenseQuery,
} from "@tanstack/react-query";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { ItemList } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import { api } from "#/lib/console-api";
import { formatDate } from "#/lib/format";
import { invalidateUser, userPasskeysQuery } from "#/lib/queries";

// Passkeys lists the User's Passkeys for a lost-device report; deleting
// one is the admin's, written to the audit under their own name.
export function Passkeys({
	sub,
	who,
	writable,
}: {
	sub: string;
	who?: string;
	writable: boolean;
}) {
	const client = useQueryClient();
	const list = useSuspenseQuery(userPasskeysQuery(sub)).data.passkeys;
	const remove = useMutation({
		mutationFn: (id: string) =>
			api(
				`/users/${encodeURIComponent(sub)}/passkeys/${encodeURIComponent(id)}`,
				{ method: "DELETE" },
			),
		onSuccess: () => invalidateUser(client, sub),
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
							{`添加于 ${formatDate(p.createdAt)} · ${p.lastUsedAt ? `最后使用 ${formatDate(p.lastUsedAt)}` : "尚未使用"}`}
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
