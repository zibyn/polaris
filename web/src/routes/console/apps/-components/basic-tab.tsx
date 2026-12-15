import { revalidateLogic, useForm, useStore } from "@tanstack/react-form";
import { useSuspenseQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { FormField, saved } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { SaveBar, Section } from "#/components/section";
import { Alert, AlertDescription } from "#/components/ui/alert";
import { Field, FieldTitle } from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "#/components/ui/select";
import { Switch } from "#/components/ui/switch";
import { basicSchema, m2mAPIs, typeName, typeWhy } from "#/lib/apps";
import { apisQuery, useSaveApplication } from "#/lib/queries";
import { DeleteApplication } from "./delete-application";
import type { TabProps } from "./tabs";

export function BasicTab({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	const isM2M = app.type === "m2m";
	// An M2M Application may call the Management API; nothing may call the
	// Account API (ADR 0015).
	const apis = useSuspenseQuery(apisQuery).data.apis;
	const registered = isM2M ? m2mAPIs(apis) : apis.filter((a) => !a.builtin);
	const defaultAPIName =
		registered.find((a) => a.identifier === app.defaultApi)?.name ??
		app.defaultApi;
	// An M2M Application's API is fixed at create; with none registered
	// there is nothing to pick.
	const picksApi = !isM2M && registered.length > 0;
	const form = useForm({
		defaultValues: {
			name: app.name,
			defaultApi: app.defaultApi ?? "",
			requireRole: app.requireRole ?? false,
		},
		validationLogic: revalidateLogic(),
		validators: { onDynamic: basicSchema },
		onSubmit: ({ value }) =>
			save.mutate(
				{
					name: value.name.trim(),
					...(picksApi && {
						defaultApi: value.defaultApi,
						// The Roles checked are on the default API: none, nothing to require.
						requireRole: !!value.defaultApi && value.requireRole,
					}),
				},
				{ onSuccess: saved },
			),
	});
	const chosenApi = useStore(form.store, (s) => s.values.defaultApi);
	return (
		<div className="space-y-4">
			<Section
				title="基本信息"
				editable={editable}
				form={form}
				footer={editable && <SaveBar save={save} />}
			>
				{/* max-w-2xl: as wide as the form's fields */}
				<div className="max-w-2xl">
					<PropRow label="类型" hint={typeWhy[app.type]}>
						<span className="text-sm">{typeName[app.type]}</span>
					</PropRow>
					{isM2M && (
						<PropRow
							label="默认 API 资源"
							hint="access token 仅对该 API 有效，创建后不能更改。调用其他 API 需另建后端服务。"
						>
							<Link
								to="/console/apis/$api"
								params={{ api: app.defaultApi ?? "" }}
								className="text-sm underline"
							>
								{defaultAPIName}
							</Link>
						</PropRow>
					)}
				</div>
				<form.Field name="name">
					{(field) => (
						<FormField field={field} label="名称">
							{(control) => (
								<Input {...control} placeholder="如：星选商城 App" />
							)}
						</FormField>
					)}
				</form.Field>
				{!isM2M && registered.length === 0 && (
					<Field>
						<FieldTitle>默认 API 资源</FieldTitle>
						<Alert variant="warning">
							<AlertDescription>
								还没有 API 资源。
								<Link to="/console/apis">添加 API 资源</Link>
							</AlertDescription>
						</Alert>
					</Field>
				)}
				{picksApi && (
					<form.Field name="defaultApi">
						{(field) => (
							<FormField
								field={field}
								label="默认 API 资源"
								help="用户的 access token 用于调用该 API，并包含用户在其中的角色。不选时不含角色。"
							>
								{({ id }) => (
									<div className="flex items-center gap-3">
										<Select
											disabled={!editable}
											value={field.state.value}
											onValueChange={(v) => field.handleChange(`${v ?? ""}`)}
										>
											<SelectTrigger id={id} className="flex-1">
												<SelectValue>
													{(v: string) =>
														registered.find((a) => a.identifier === v)?.name ??
														"不选"
													}
												</SelectValue>
											</SelectTrigger>
											<SelectContent>
												<SelectItem value="">不选</SelectItem>
												{registered.map((a) => (
													<SelectItem key={a.identifier} value={a.identifier}>
														{a.name}
														<span className="font-mono text-muted-foreground text-xs">
															{a.identifier}
														</span>
													</SelectItem>
												))}
											</SelectContent>
										</Select>
										{app.defaultApi && (
											<Link
												to="/console/apis/$api"
												params={{ api: app.defaultApi }}
												className="text-sm underline"
											>
												查看 API 资源
											</Link>
										)}
									</div>
								)}
							</FormField>
						)}
					</form.Field>
				)}
				{picksApi && (
					<form.Field name="requireRole">
						{(field) => (
							<FormField
								field={field}
								label="要求用户有角色"
								help={
									chosenApi
										? "开启后，在默认 API 资源上没有角色的用户无法登录该应用，已登录的无法续期。"
										: "需先选择默认 API 资源。"
								}
							>
								{({ id }) => (
									<Switch
										id={id}
										disabled={!editable || !chosenApi}
										checked={!!chosenApi && field.state.value}
										onCheckedChange={field.handleChange}
									/>
								)}
							</FormField>
						)}
					</form.Field>
				)}
			</Section>
			{editable && <DeleteApplication app={app} />}
		</div>
	);
}
