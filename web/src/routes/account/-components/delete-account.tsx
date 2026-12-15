import { revalidateLogic, useForm, useStore } from "@tanstack/react-form";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { FormError, FormField } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { deleteSchema } from "#/lib/account";
import { api, forget } from "#/lib/account-api";
import type { Guard } from "./guard";
import { Muted } from "./muted";

export function DeleteAccount({
	guard,
	onDeleted,
}: {
	guard: Guard;
	onDeleted: () => void;
}) {
	const [open, setOpen] = useState(false);
	const remove = useMutation({
		mutationFn: () => api("/me", { method: "DELETE" }),
		onSuccess: () => {
			forget();
			onDeleted();
		},
	});
	const form = useForm({
		defaultValues: { confirm: "" },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: deleteSchema },
		onSubmit: () => remove.mutate(),
	});
	const confirmed = useStore(
		form.store,
		(s) => s.values.confirm.trim() === "注销",
	);
	return (
		<>
			<PropRow
				label="注销账号"
				actions={
					<Button
						variant="destructive"
						size="sm"
						onClick={() => guard(() => setOpen(true))}
					>
						注销
					</Button>
				}
			>
				<Muted>立即生效，无法撤销</Muted>
			</PropRow>
			<Dialog open={open} onOpenChange={setOpen}>
				<DialogContent>
					<DialogTitle>注销账号</DialogTitle>
					<DialogDescription>
						所有登录方式、设备和数据将立即删除，并通知各应用。此操作无法撤销。
					</DialogDescription>
					<form
						noValidate
						className="space-y-3"
						onSubmit={(e) => {
							e.preventDefault();
							form.handleSubmit();
						}}
					>
						<form.Field name="confirm">
							{(field) => (
								<FormField field={field} label="输入「注销」确认">
									{(control) => <Input {...control} placeholder="注销" />}
								</FormField>
							)}
						</form.Field>
						<FormError error={remove.error} />
						<div className="flex justify-end gap-2">
							<Button
								type="button"
								variant="outline"
								onClick={() => setOpen(false)}
							>
								取消
							</Button>
							<Button
								type="submit"
								variant="destructive"
								disabled={!confirmed || remove.isPending}
							>
								永久注销
							</Button>
						</div>
					</form>
				</DialogContent>
			</Dialog>
		</>
	);
}
