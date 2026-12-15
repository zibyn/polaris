import { useState } from "react";
import { FormError, saved } from "#/components/form";
import { Badge } from "#/components/ui/badge";
import { Button } from "#/components/ui/button";
import { Checkbox } from "#/components/ui/checkbox";
import {
	Field,
	FieldLabel,
	FieldLegend,
	FieldSet,
} from "#/components/ui/field";
import { Label } from "#/components/ui/label";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "#/components/ui/select";
import type { RoleInfo } from "#/lib/api-types";
import { toggled } from "#/lib/apis";
import { managementAPI } from "#/lib/users";
import { useSetRoles } from "./use-set-roles";

// AssignRoles sets the User's Roles on one API resource at a time; switching
// API resource starts over from what they hold there.
export function AssignRoles({
	sub,
	apis,
	roles,
	heldOn,
	onDone,
}: {
	sub: string;
	apis: string[];
	roles: RoleInfo[];
	heldOn: (api: string) => string[];
	onDone: () => void;
}) {
	const save = useSetRoles(sub);
	// A business API first: that's what an admin most often comes to give.
	const [apiID, setAPI] = useState(
		apis.find((a) => a !== managementAPI) ?? apis[0],
	);
	const [keys, setKeys] = useState(() => heldOn(apiID));
	const choices = roles.filter((r) => r.api === apiID);
	return (
		<div className="flex flex-col gap-5">
			<Field>
				<FieldLabel>API 资源</FieldLabel>
				<Select
					value={apiID}
					onValueChange={(v) => {
						const next = `${v ?? ""}`;
						setAPI(next);
						setKeys(heldOn(next));
						save.reset();
					}}
				>
					<SelectTrigger aria-label="API 资源">
						<SelectValue>
							{(v: string) => roles.find((r) => r.api === v)?.apiName}
						</SelectValue>
					</SelectTrigger>
					<SelectContent>
						{apis.map((a) => (
							<SelectItem key={a} value={a}>
								{roles.find((r) => r.api === a)?.apiName}
								<span className="font-mono text-muted-foreground text-xs">
									{a}
								</span>
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			</Field>
			<FieldSet>
				<FieldLegend variant="label">角色</FieldLegend>
				<div className="divide-y rounded-lg border">
					{choices.map((r) => (
						<Label key={r.key} className="flex px-3 py-2 font-normal">
							<Checkbox
								checked={keys.includes(r.key)}
								onCheckedChange={(on) => setKeys(toggled(keys, [r.key], on))}
							/>
							{r.name}
							{r.builtin && <Badge variant="secondary">内置</Badge>}
							<span className="ml-auto font-mono text-muted-foreground text-xs">
								{r.key}
							</span>
						</Label>
					))}
				</div>
			</FieldSet>
			<FormError error={save.error} />
			<div className="flex gap-2">
				<Button
					disabled={save.isPending}
					onClick={() =>
						save.mutate(
							{ api: apiID, roles: keys },
							{
								onSuccess: () => {
									saved();
									onDone();
								},
							},
						)
					}
				>
					保存
				</Button>
				<Button variant="ghost" onClick={onDone}>
					取消
				</Button>
			</div>
		</div>
	);
}
