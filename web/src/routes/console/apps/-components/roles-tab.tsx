import { useForm } from "@tanstack/react-form";
import {
	useMutation,
	useQueryClient,
	useSuspenseQuery,
} from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import { Alert, AlertDescription } from "#/components/ui/alert";
import { Checkbox } from "#/components/ui/checkbox";
import { FieldLegend, FieldSet } from "#/components/ui/field";
import { Label } from "#/components/ui/label";
import type { Application } from "#/lib/api-types";
import { api } from "#/lib/console-api";
import {
	apisQuery,
	applicationRolesQuery,
	invalidateRoles,
} from "#/lib/queries";
import { managementAPI } from "#/lib/users";
import { useCan } from "#/routes/console/route";

// RolesTab assigns the Roles an M2M Application holds on its one API; its
// access token carries them (ADR 0015). Management API Roles need
// admin-roles:assign, like everywhere else.
export function RolesTab({ app }: { app: Application }) {
	const can = useCan();
	const client = useQueryClient();
	const { apis } = useSuspenseQuery(apisQuery).data;
	const held = useSuspenseQuery(applicationRolesQuery(app.clientId)).data.roles;
	const apiDef = apis.find((a) => a.identifier === app.defaultApi);
	const roles = apiDef?.roles ?? [];
	const editable = can(
		app.defaultApi === managementAPI ? "admin-roles:assign" : "roles:assign",
	);
	const save = useMutation({
		mutationFn: (keys: string[]) =>
			api(`/applications/${app.clientId}/roles`, {
				method: "PUT",
				body: { roles: keys },
			}),
		// Role counts on the API pages change with it.
		onSuccess: () => invalidateRoles(client),
	});
	const form = useForm({
		defaultValues: { roles: held },
		onSubmit: ({ value }) => save.mutate(value.roles, { onSuccess: saved }),
	});
	if (roles.length === 0) {
		return (
			<Section title="角色" editable={false}>
				<Alert>
					<AlertDescription>
						该 API 资源还没有角色。
						<Link
							to="/console/apis/$api"
							params={{ api: app.defaultApi ?? "" }}
							className="underline"
						>
							添加角色
						</Link>
					</AlertDescription>
				</Alert>
			</Section>
		);
	}
	return (
		<Section
			title="角色"
			intro="应用的 access token 包含勾选的角色及其权限。"
			editable={editable}
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			<form.Field name="roles">
				{(field) => (
					<FieldSet>
						<FieldLegend
							variant="label"
							className="text-[13px] text-muted-foreground font-normal"
						>
							{apiDef?.name}
						</FieldLegend>
						<div className="flex flex-wrap gap-x-4 gap-y-2">
							{roles.map((r) => (
								<Label key={r.key} className="font-normal">
									<Checkbox
										disabled={!editable}
										checked={field.state.value.includes(r.key)}
										onCheckedChange={(on) =>
											field.handleChange(
												on
													? [...field.state.value, r.key]
													: field.state.value.filter((k) => k !== r.key),
											)
										}
									/>
									{r.name}
								</Label>
							))}
						</div>
					</FieldSet>
				)}
			</form.Field>
		</Section>
	);
}
