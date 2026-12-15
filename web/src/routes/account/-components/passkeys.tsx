import {
	useMutation,
	useQueryClient,
	useSuspenseQuery,
} from "@tanstack/react-query";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed, saved } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import { lastPasskeyNote } from "#/lib/account";
import { api } from "#/lib/account-api";
import {
	accountPasskeysQuery,
	invalidateAccountPasskeys,
} from "#/lib/account-queries";
import type { AccountMe } from "#/lib/api-types";
import { formatDate } from "#/lib/format";
import {
	type CreationOptions,
	createPasskey,
	type Passkey,
	passkeySupported,
} from "#/lib/passkey";
import type { Guard } from "./guard";
import { Muted } from "./muted";
import { RenamePasskey } from "./rename-passkey";

// Passkeys lists the User's Passkeys and adds one through the browser's
// system dialog; renaming is anyone's business, deleting a guarded one.
export function Passkeys({ me, guard }: { me: AccountMe; guard: Guard }) {
	const queryClient = useQueryClient();
	const { passkeys } = useSuspenseQuery(accountPasskeysQuery).data;
	const [renaming, setRenaming] = useState<Passkey | null>(null);
	const [deleting, setDeleting] = useState<Passkey | null>(null);
	const add = useMutation({
		mutationFn: async () => {
			const { options } = await api<{ options: CreationOptions }>(
				"/passkeys/options",
				{ method: "POST" },
			);
			return api("/passkeys", {
				method: "POST",
				body: await createPasskey(options),
			});
		},
		onSuccess: async () => {
			await invalidateAccountPasskeys(queryClient);
			saved();
		},
		onError: failed("添加 Passkey 失败"),
	});
	const remove = useMutation({
		mutationFn: (id: string) => api(`/passkeys/${id}`, { method: "DELETE" }),
		onSuccess: async () => {
			await invalidateAccountPasskeys(queryClient);
		},
		onError: failed("删除 Passkey 失败"),
	});
	const lastNote = lastPasskeyNote(me);
	return (
		<>
			{passkeys.map((p, i) => (
				<PropRow
					key={p.id}
					label={i === 0 && "Passkey"}
					hint={`添加于 ${formatDate(p.createdAt)} · ${
						p.lastUsedAt ? `最后使用 ${formatDate(p.lastUsedAt)}` : "尚未使用"
					}`}
					actions={
						<>
							<Button variant="ghost" size="sm" onClick={() => setRenaming(p)}>
								重命名
							</Button>
							<Button
								variant="ghost"
								size="sm"
								disabled={remove.isPending}
								onClick={() => guard(() => setDeleting(p))}
							>
								删除
							</Button>
						</>
					}
				>
					<span className="block truncate">{p.name}</span>
				</PropRow>
			))}
			{passkeySupported && (
				<PropRow
					label={passkeys.length === 0 && "Passkey"}
					actions={
						<Button
							variant="ghost"
							size="sm"
							disabled={add.isPending}
							onClick={() => guard(() => add.mutate())}
						>
							添加 Passkey
						</Button>
					}
				>
					<Muted>保存在设备或密码管理器中，登录无需验证码</Muted>
				</PropRow>
			)}
			{renaming && (
				<RenamePasskey passkey={renaming} onClose={() => setRenaming(null)} />
			)}
			{lastNote ? (
				<ConfirmDialog
					open={deleting !== null}
					onOpenChange={(open) => !open && setDeleting(null)}
					title="不能删除这把 Passkey"
				>
					{lastNote}
				</ConfirmDialog>
			) : (
				<ConfirmDialog
					open={deleting !== null}
					onOpenChange={(open) => !open && setDeleting(null)}
					title="删除 Passkey？"
					action="删除"
					onConfirm={() => {
						if (deleting) remove.mutate(deleting.id);
						setDeleting(null);
					}}
				>
					删除后无法再用该 Passkey 登录。此操作无法撤销。
				</ConfirmDialog>
			)}
		</>
	);
}
