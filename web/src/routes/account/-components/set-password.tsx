import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FormError, FormField, saved } from "#/components/form";
import { Button } from "#/components/ui/button";
import { Dialog, DialogContent, DialogTitle } from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { passwordSchema } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";

export function SetPassword({ onClose }: { onClose: () => void }) {
	const queryClient = useQueryClient();
	const save = useMutation({
		mutationFn: (password: string) =>
			api("/password", { method: "PUT", body: { password } }),
		onSuccess: async () => {
			await invalidateAccountMe(queryClient);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { password: "" },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: passwordSchema },
		onSubmit: ({ value }) => save.mutate(value.password),
	});
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>设置密码</DialogTitle>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<form.Field name="password">
						{(field) => (
							<FormField field={field} label="新密码">
								{(control) => (
									<Input
										{...control}
										type="password"
										autoComplete="new-password"
										placeholder="至少 8 位"
									/>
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
