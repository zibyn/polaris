import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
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
import type { Identifier } from "#/lib/api-types";
import { api } from "#/lib/console-api";
import { kindName } from "#/lib/labels";
import { invalidateUser } from "#/lib/queries";

// ChangeIdentifier sets or replaces a phone number, email or username. What
// an Identifier may be — normalising, uniqueness — is the server's call in
// its own words, as with 创建用户, so only emptiness is checked here.
export function ChangeIdentifier({
	sub,
	kind,
	current,
	onClose,
}: {
	sub: string;
	kind: Identifier["kind"];
	current?: string;
	onClose: () => void;
}) {
	const client = useQueryClient();
	const save = useMutation({
		mutationFn: (value: string) =>
			api(`/users/${encodeURIComponent(sub)}/identifiers/${kind}`, {
				method: "PUT",
				body: { value },
			}),
		onSuccess: async () => {
			await invalidateUser(client, sub);
			saved();
			onClose();
		},
	});
	const form = useForm({
		defaultValues: { value: "" },
		validationLogic: revalidateLogic(),
		validators: {
			onDynamic: z.object({
				value: z.string().trim().min(1, `请输入${kindName[kind]}。`),
			}),
		},
		onSubmit: ({ value }) => save.mutate(value.value.trim()),
	});
	const what = kindName[kind];
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>{current ? `更换${what}` : `绑定${what}`}</DialogTitle>
				<DialogDescription>
					{current
						? `当前为 ${current}。保存后原${what}不能再用于登录。`
						: `绑定后可用于登录，视为已验证。`}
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
						<form.Field name="value">
							{(field) => (
								<FormField field={field} label={current ? `新${what}` : what}>
									{(control) => (
										<Input
											{...control}
											type={
												kind === "phone"
													? "tel"
													: kind === "email"
														? "email"
														: "text"
											}
											autoComplete="off"
											placeholder={
												kind === "phone"
													? "+86 手机号"
													: kind === "email"
														? "邮箱"
														: "用户名"
											}
										/>
									)}
								</FormField>
							)}
						</form.Field>
					</FieldGroup>
					<FormError error={save.error} />
					<div className="flex justify-end gap-2">
						<Button type="button" variant="outline" onClick={onClose}>
							取消
						</Button>
						<Button type="submit" disabled={save.isPending}>
							保存
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}
