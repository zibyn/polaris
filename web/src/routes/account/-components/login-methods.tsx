import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { failed } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { AccountMe } from "#/lib/api-types";
import { formatDate } from "#/lib/format";
import { kindName } from "#/lib/labels";
import { BindIdentifier } from "./bind-identifier";
import type { Guard } from "./guard";
import { Muted } from "./muted";
import { toProvider } from "./to-provider";

export function LoginMethods({ me, guard }: { me: AccountMe; guard: Guard }) {
	const queryClient = useQueryClient();
	const [editing, setEditing] = useState<"phone" | "email" | null>(null);
	const unbind = useMutation({
		mutationFn: (kind: string) =>
			api(`/identifiers/${kind}`, { method: "DELETE" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed("解绑失败"),
	});
	const unbindProvider = useMutation({
		mutationFn: (id: string) => api(`/providers/${id}`, { method: "DELETE" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed("解绑失败"),
	});
	const bindProvider = useMutation({
		mutationFn: (id: string) => toProvider(id, "bind"),
		onError: failed("绑定失败"),
	});
	const username = me.identifiers.find((i) => i.kind === "username");
	return (
		<Section title="登录方式" id="methods">
			<ItemList>
				{(["phone", "email"] as const).map((kind) => {
					const id = me.identifiers.find((i) => i.kind === kind);
					return (
						<PropRow
							key={kind}
							label={kindName[kind]}
							actions={
								id ? (
									<>
										<Button
											variant="ghost"
											size="sm"
											onClick={() => guard(() => setEditing(kind))}
										>
											更换
										</Button>
										<Button
											variant="ghost"
											size="sm"
											disabled={unbind.isPending}
											onClick={() => guard(() => unbind.mutate(kind))}
										>
											解绑
										</Button>
									</>
								) : (
									<Button
										variant="ghost"
										size="sm"
										onClick={() => guard(() => setEditing(kind))}
									>
										绑定
									</Button>
								)
							}
						>
							{id?.value ?? <Muted>未绑定</Muted>}
						</PropRow>
					);
				})}
				{username && <PropRow label="用户名">{username.value}</PropRow>}
				{me.externalIdentities.map((x) => (
					<PropRow
						key={x.provider}
						label={x.name}
						hint={`${formatDate(x.boundAt)}${x.enabled ? "" : " · 已停用"}`}
						actions={
							<Button
								variant="ghost"
								size="sm"
								disabled={unbindProvider.isPending}
								onClick={() => guard(() => unbindProvider.mutate(x.provider))}
							>
								解绑
							</Button>
						}
					>
						已绑定外部账号
					</PropRow>
				))}
				{me.providers
					.filter(
						(p) => !me.externalIdentities.some((x) => x.provider === p.id),
					)
					.map((p) => (
						<PropRow
							key={p.id}
							label={p.name}
							actions={
								<Button
									variant="ghost"
									size="sm"
									disabled={bindProvider.isPending}
									onClick={() => guard(() => bindProvider.mutate(p.id))}
								>
									绑定
								</Button>
							}
						>
							<Muted>未绑定外部账号</Muted>
						</PropRow>
					))}
			</ItemList>
			{editing && (
				<BindIdentifier kind={editing} onClose={() => setEditing(null)} />
			)}
		</Section>
	);
}
