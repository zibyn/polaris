import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { FormError, FormField, saved } from "#/components/form";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { FieldGroup } from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import { bindSchema } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import { kindName } from "#/lib/labels";

// BindIdentifier verifies a new phone number or email with a code and binds
// it in place of the User's.
export function BindIdentifier({
	kind,
	onClose,
}: {
	kind: "phone" | "email";
	onClose: () => void;
}) {
	const queryClient = useQueryClient();
	const [sent, setSent] = useState(false);
	const send = useMutation({
		mutationFn: (value: string) =>
			api(`/identifiers/${kind}/code`, { method: "POST", body: { value } }),
		onSuccess: () => setSent(true),
	});
	const bind = useMutation({
		mutationFn: (v: { value: string; code: string }) =>
			api(`/identifiers/${kind}`, { method: "PUT", body: v }),
		onSuccess: async () => {
			await invalidateAccountMe(queryClient);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { value: "", code: "" },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: bindSchema(kind, sent) },
		onSubmit: ({ value }) =>
			sent ? bind.mutate(value) : send.mutate(value.value),
	});
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>绑定新{kindName[kind]}</DialogTitle>
				<DialogDescription>
					验证码将发送到新{kindName[kind]}，无需验证原来的。
				</DialogDescription>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<FieldGroup className="gap-3">
						<form.Field
							name="value"
							listeners={{ onChange: () => setSent(false) }}
						>
							{(field) => (
								<FormField field={field} label={`新${kindName[kind]}`}>
									{(control) => (
										<Input
											{...control}
											type={kind === "phone" ? "tel" : "email"}
											autoComplete={kind === "phone" ? "tel" : "email"}
											placeholder={kind === "phone" ? "+86 手机号" : "邮箱"}
										/>
									)}
								</FormField>
							)}
						</form.Field>
						{sent && (
							<form.Field name="code">
								{(field) => (
									<FormField field={field} label="验证码">
										{(control) => (
											<Input
												{...control}
												inputMode="numeric"
												autoComplete="one-time-code"
												placeholder="6 位验证码"
											/>
										)}
									</FormField>
								)}
							</form.Field>
						)}
					</FieldGroup>
					<FormError error={send.error ?? bind.error} />
					<div className="flex justify-end gap-2">
						{sent && (
							<Button
								type="button"
								variant="ghost"
								disabled={send.isPending}
								onClick={() => send.mutate(form.state.values.value)}
							>
								重新发送
							</Button>
						)}
						<Button type="submit" disabled={send.isPending || bind.isPending}>
							{sent ? "确认绑定" : "发送验证码"}
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}
