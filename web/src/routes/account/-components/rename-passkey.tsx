import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FormError, FormField, saved } from "#/components/form";
import { Button } from "#/components/ui/button";
import { Dialog, DialogContent, DialogTitle } from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { passkeyNameSchema } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountPasskeys } from "#/lib/account-queries";
import type { Passkey } from "#/lib/passkey";

// RenamePasskey gives a Passkey a name its owner knows it by.
export function RenamePasskey({
	passkey,
	onClose,
}: {
	passkey: Passkey;
	onClose: () => void;
}) {
	const queryClient = useQueryClient();
	const save = useMutation({
		mutationFn: (name: string) =>
			api(`/passkeys/${passkey.id}`, { method: "PATCH", body: { name } }),
		onSuccess: async () => {
			await invalidateAccountPasskeys(queryClient);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { name: passkey.name },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: passkeyNameSchema },
		onSubmit: ({ value }) => save.mutate(value.name.trim()),
	});
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>重命名 Passkey</DialogTitle>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<form.Field name="name">
						{(field) => (
							<FormField field={field} label="名称">
								{(control) => (
									<Input {...control} placeholder="工作电脑" maxLength={64} />
								)}
							</FormField>
						)}
					</form.Field>
					<FormError error={save.error} />
					<div className="flex justify-end">
						<Button type="submit" disabled={save.isPending}>
							保存
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}
