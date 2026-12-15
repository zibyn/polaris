import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { failed, saved } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import {
	EditProfileDetails,
	ProfileDetails,
} from "#/components/profile-details";
import { ProfileNicknameDialog } from "#/components/profile-nickname-dialog";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import { UserAvatar } from "#/components/user-avatar";
import { avatarProblem } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { AccountMe, Profile } from "#/lib/api-types";
import { primaryIdentifier } from "#/lib/users";
import { Muted } from "./muted";

// ProfileSection is the 用户资料 every Application shows: the nickname, the
// avatar and the details. None is a sensitive action.
export function ProfileSection({ me }: { me: AccountMe }) {
	const queryClient = useQueryClient();
	const [editing, setEditing] = useState(false);
	const [editingDetails, setEditingDetails] = useState(false);
	const file = useRef<HTMLInputElement>(null);
	const onSaved = async () => {
		await invalidateAccountMe(queryClient);
		saved();
	};
	const upload = useMutation({
		mutationFn: (f: File) =>
			api<Profile>("/avatar", { method: "PUT", body: f }),
		onSuccess: onSaved,
		onError: failed("上传头像失败"),
	});
	const remove = useMutation({
		mutationFn: () => api<Profile>("/avatar", { method: "DELETE" }),
		onSuccess: onSaved,
		onError: failed("移除头像失败"),
	});
	return (
		<Section title="个人资料" id="profile">
			<ItemList>
				<PropRow
					label="昵称"
					hint={me.nickname ? undefined : "应用中显示手机号或邮箱"}
					actions={
						<Button variant="ghost" size="sm" onClick={() => setEditing(true)}>
							修改
						</Button>
					}
				>
					{me.nickname ?? <Muted>未设置</Muted>}
				</PropRow>
				<PropRow
					label="头像"
					hint="JPEG、PNG 或 WebP，不超过 5 MB，裁剪为正方形"
					actions={
						<>
							<input
								ref={file}
								type="file"
								accept="image/jpeg,image/png,image/webp"
								className="hidden"
								onChange={(e) => {
									const f = e.target.files?.[0];
									e.target.value = "";
									if (!f) return;
									const problem = avatarProblem(f);
									if (problem) toast.error(problem);
									else upload.mutate(f);
								}}
							/>
							{me.picture && (
								<Button
									variant="ghost"
									size="sm"
									disabled={remove.isPending}
									onClick={() => remove.mutate()}
								>
									移除
								</Button>
							)}
							<Button
								variant="ghost"
								size="sm"
								disabled={upload.isPending}
								onClick={() => file.current?.click()}
							>
								{me.picture ? "更换" : "上传"}
							</Button>
						</>
					}
				>
					<UserAvatar
						name={me.nickname ?? primaryIdentifier(me.identifiers)}
						picture={me.picture}
						size="sm"
					/>
				</PropRow>
				<PropRow
					label="详细资料"
					actions={
						<Button
							variant="ghost"
							size="sm"
							onClick={() => setEditingDetails(true)}
						>
							修改
						</Button>
					}
				>
					<ProfileDetails p={me} />
				</PropRow>
			</ItemList>
			{editing && (
				<ProfileNicknameDialog
					nickname={me.nickname ?? ""}
					save={(nickname) =>
						api<Profile>("/profile", { method: "PATCH", body: { nickname } })
					}
					onSaved={() => invalidateAccountMe(queryClient)}
					onClose={() => setEditing(false)}
				/>
			)}
			{editingDetails && (
				<EditProfileDetails
					p={me}
					save={(body) => api<Profile>("/profile", { method: "PATCH", body })}
					onSaved={onSaved}
					onClose={() => setEditingDetails(false)}
				/>
			)}
		</Section>
	);
}
