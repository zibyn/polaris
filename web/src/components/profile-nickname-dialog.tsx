// 修改昵称 dialog shared by the account center and the console. The server
// checks the nickname; its refusal shows in the form.

import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation } from "@tanstack/react-query";
import { FormError, FormField, saved } from "#/components/form";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { nicknameSchema } from "#/lib/account";

export function ProfileNicknameDialog({
	nickname,
	save,
	onSaved,
	onClose,
}: {
	nickname: string;
	save: (nickname: string) => Promise<unknown>;
	onSaved: () => Promise<void> | void;
	onClose: () => void;
}) {
	const mutation = useMutation({
		mutationFn: save,
		onSuccess: async () => {
			await onSaved();
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { nickname },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: nicknameSchema },
		onSubmit: ({ value }) => mutation.mutate(value.nickname.trim()),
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
					<FormError error={mutation.error} />
					<div className="flex justify-end gap-2">
						<Button type="button" variant="outline" onClick={onClose}>
							取消
						</Button>
						<Button type="submit" disabled={mutation.isPending}>
							保存
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}
