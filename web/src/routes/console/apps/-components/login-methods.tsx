import { useForm, useStore } from "@tanstack/react-form";
import { useQuery } from "@tanstack/react-query";
import { FormField, saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import { Checkbox } from "#/components/ui/checkbox";
import { FieldLegend, FieldSet } from "#/components/ui/field";
import { Label } from "#/components/ui/label";
import { Switch } from "#/components/ui/switch";
import { appLoginMethods } from "#/lib/labels";
import { providersQuery, useSaveApplication } from "#/lib/queries";
import type { TabProps } from "./tabs";

// LoginMethods is the 登录方式 section: follow the instance, or only the
// ones ticked, as far as the instance has them on (ADR 0027). The built-in
// Applications always follow, so they don't show it.
export function LoginMethods({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	// Without config:read the Providers can't be listed; the ones chosen
	// still show, by ID.
	const providers =
		useQuery({ ...providersQuery, retry: false }).data?.providers ?? [];
	const chosen = app.loginMethods?.providers ?? [];
	const listed = [
		...providers.map((p) => ({
			id: p.id,
			name: p.enabled ? p.name : `${p.name}（已停用）`,
		})),
		...chosen
			.filter((id) => !providers.some((p) => p.id === id))
			.map((id) => ({ id, name: id })),
	];
	const form = useForm({
		defaultValues: {
			own: !!app.loginMethods,
			methods: app.loginMethods?.methods ?? [],
			providers: chosen,
		},
		onSubmit: ({ value }) =>
			save.mutate(
				{
					loginMethods: value.own
						? { methods: value.methods, providers: value.providers }
						: undefined,
				},
				{ onSuccess: saved },
			),
	});
	const own = useStore(form.store, (s) => s.values.own);
	const tick = <T extends string>(list: T[], key: T, on: boolean) =>
		on ? [...list, key] : list.filter((k) => k !== key);
	return (
		<Section
			title="登录方式"
			intro="默认跟随实例的登录方式和已启用的认证源。指定后仅可使用勾选且实例已开启的方式，用其他方式登录的用户进入该应用时需重新登录。"
			editable={editable}
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			<form.Field name="own">
				{(field) => (
					<FormField field={field} label="只允许指定的登录方式">
						{({ id }) => (
							<Switch
								id={id}
								disabled={!editable}
								checked={field.state.value}
								onCheckedChange={field.handleChange}
							/>
						)}
					</FormField>
				)}
			</form.Field>
			{own && (
				<>
					<form.Field name="methods">
						{(field) => (
							<div className="flex flex-wrap gap-x-4 gap-y-2">
								{appLoginMethods.map(([key, name]) => (
									<Label key={key} className="font-normal">
										<Checkbox
											disabled={!editable}
											checked={field.state.value.includes(key)}
											onCheckedChange={(on) =>
												field.handleChange(tick(field.state.value, key, on))
											}
										/>
										{name}
									</Label>
								))}
							</div>
						)}
					</form.Field>
					{listed.length > 0 && (
						<form.Field name="providers">
							{(field) => (
								<FieldSet>
									<FieldLegend
										variant="label"
										className="text-[13px] text-muted-foreground font-normal"
									>
										认证源
									</FieldLegend>
									<div className="flex flex-wrap gap-x-4 gap-y-2">
										{listed.map((p) => (
											<Label key={p.id} className="font-normal">
												<Checkbox
													disabled={!editable}
													checked={field.state.value.includes(p.id)}
													onCheckedChange={(on) =>
														field.handleChange(
															tick(field.state.value, p.id, on),
														)
													}
												/>
												{p.name}
											</Label>
										))}
									</div>
								</FieldSet>
							)}
						</form.Field>
					)}
				</>
			)}
		</Section>
	);
}
