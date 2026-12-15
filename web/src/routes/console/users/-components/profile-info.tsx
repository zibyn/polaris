import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { saved } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import {
	EditProfileDetails,
	ProfileDetails,
} from "#/components/profile-details";
import { ProfileNicknameDialog } from "#/components/profile-nickname-dialog";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import { UserAvatar } from "#/components/user-avatar";
import type { UserDetail } from "#/lib/api-types";
import { api } from "#/lib/console-api";
import { invalidateUser } from "#/lib/queries";
import { primaryIdentifier } from "#/lib/users";
import type { UserAction } from "./user-action";

export function ProfileInfo({
	user: u,
	writable,
	act,
}: {
	user: UserDetail;
	writable: boolean;
	act: UserAction;
}) {
	const name = primaryIdentifier(u.identifiers);
	const [renaming, setRenaming] = useState(false);
	const [editingDetails, setEditingDetails] = useState(false);
	const client = useQueryClient();
	return (
		<>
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
										<Button size="sm" variant="ghost" disabled={act.isPending}>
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
				<ProfileNicknameDialog
					nickname={u.nickname ?? ""}
					save={(nickname) =>
						api(`/users/${encodeURIComponent(u.sub)}/profile`, {
							method: "PATCH",
							body: { nickname },
						})
					}
					onSaved={async () => {
						await invalidateUser(client, u.sub);
					}}
					onClose={() => setRenaming(false)}
				/>
			)}
		</>
	);
}
