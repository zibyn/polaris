import { revalidateLogic, useForm } from "@tanstack/react-form";
import { FormError, FormField, saved } from "#/components/form";
import { PermissionPicker } from "#/components/permission-picker";
import { Button } from "#/components/ui/button";
import { FieldLegend, FieldSet } from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import type { APIDef, RoleDef } from "#/lib/api-types";
import { roleSchema } from "#/lib/apis";
import { api, apiPath } from "#/lib/console-api";
import { useAPIMutation } from "#/lib/queries";

// RoleForm edits a Role; without one it defines a new one. Without onDone
// it is the Role page's own form: no 取消, and it stays after saving.
export function RoleForm({
	def,
	role,
	onDone,
}: {
	def: APIDef;
	role?: RoleDef;
	onDone?: () => void;
}) {
	const put = useAPIMutation(
		(v: { key: string; name: string; permissions: string[] }) =>
			api(`${apiPath(def.identifier)}/roles/${encodeURIComponent(v.key)}`, {
				method: "PUT",
				body: {
					name: v.name,
					permissions: v.permissions,
					// 默认 Role is toggled on the row; keep it as it is here, so
					// an edit never clears it.
					default: role?.default ?? false,
				},
			}),
	);
	const form = useForm({
		defaultValues: {
			key: role?.key ?? "",
			name: role?.name ?? "",
			permissions: role?.permissions ?? [],
		},
		validationLogic: revalidateLogic(),
		validators: { onDynamic: roleSchema },
		onSubmit: ({ value }) =>
			put.mutate(
				{ ...value, key: value.key.trim(), name: value.name.trim() },
				{
					onSuccess: () => {
						saved();
						onDone?.();
					},
				},
			),
	});
	return (
		<form
			noValidate
			className="flex flex-col gap-5"
			onSubmit={(e) => {
				e.preventDefault();
				form.handleSubmit();
			}}
		>
			{!role && (
				<form.Field name="key">
					{(field) => (
						<FormField field={field} label="角色 key">
							{(control) => (
								<Input
									{...control}
									placeholder="如：editor"
									className="font-mono"
								/>
							)}
						</FormField>
					)}
				</form.Field>
			)}
			<form.Field name="name">
				{(field) => (
					<FormField field={field} label="名称">
						{(control) => <Input {...control} placeholder="如：编辑" />}
					</FormField>
				)}
			</form.Field>
			<form.Field name="permissions">
				{(field) => (
					<FieldSet>
						<FieldLegend variant="label">权限</FieldLegend>
						{def.permissions.length === 0 ? (
							<p className="text-muted-foreground text-[13px]">
								该 API 资源还没有权限，请先在「权限」标签页中添加。
							</p>
						) : (
							<PermissionPicker
								permissions={def.permissions}
								value={field.state.value}
								onChange={field.handleChange}
							/>
						)}
					</FieldSet>
				)}
			</form.Field>
			<FormError error={put.error} />
			<div className="flex gap-2">
				<Button type="submit" disabled={put.isPending}>
					保存
				</Button>
				{onDone && (
					<Button type="button" variant="ghost" onClick={onDone}>
						取消
					</Button>
				)}
			</div>
		</form>
	);
}
