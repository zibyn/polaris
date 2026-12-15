import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { FormField, failed, saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import {
	Field,
	FieldContent,
	FieldDescription,
	FieldLabel,
	FieldLegend,
	FieldSet,
} from "#/components/ui/field";
import { RadioGroup, RadioGroupItem } from "#/components/ui/radio-group";
import { Textarea } from "#/components/ui/textarea";
import type { TokenAuthMethod } from "#/lib/api-types";
import { jwksSchema, jwksText } from "#/lib/apps";
import { api } from "#/lib/console-api";
import { invalidateApplications, useSaveApplication } from "#/lib/queries";
import { ClientSecret } from "./client-secret";
import type { TabProps } from "./tabs";

// authMethods are the two 客户端认证方式 a non-public Application picks
// from; only one works at a time (ADR 0023).
const authMethods: {
	value: Exclude<TokenAuthMethod, "none">;
	label: string;
	help: string;
}[] = [
	{
		value: "client_secret_basic",
		label: "共享密钥",
		help: "后端用 client secret 换取令牌。",
	},
	{
		value: "private_key_jwt",
		label: "私钥签名",
		help: "后端用私钥签名（RS256 或 ES256），以下方登记的公钥验证。client secret 不再可用。",
	},
];

// ClientAuthn is the 客户端认证方式 block: which method is on, the secret
// while it is the shared one, and the 应用公钥, saved apart from the
// method so a backend can be given its keys before the switch.
export function ClientAuthn({ app, editable }: TabProps) {
	const client = useQueryClient();
	const save = useSaveApplication(app);
	const [asked, setAsked] = useState<TokenAuthMethod | null>(null);
	// The secret switching back issued; shown this once, like on create.
	const [issued, setIssued] = useState<string>();
	const change = useMutation({
		mutationFn: (method: TokenAuthMethod) =>
			api<{ secret?: string }>(`/applications/${app.clientId}/auth-method`, {
				method: "POST",
				body: { method },
			}),
		onSuccess: (out) => {
			setIssued(out.secret);
			return invalidateApplications(client);
		},
		onError: failed("切换客户端认证方式失败"),
	});
	const form = useForm({
		defaultValues: { jwks: jwksText(app.jwks) },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: jwksSchema },
		onSubmit: ({ value }) =>
			save.mutate({ jwks: JSON.parse(value.jwks) }, { onSuccess: saved }),
	});
	const keyless = !app.jwks?.keys.length;
	const toKeys = asked === "private_key_jwt";
	return (
		<Section
			title="客户端认证方式"
			intro="后端换取令牌时的身份认证方式，同一时间只能使用一种。"
			editable={editable}
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			<FieldSet>
				<FieldLegend variant="label">认证方式</FieldLegend>
				<RadioGroup
					value={app.tokenAuthMethod}
					onValueChange={(v) => setAsked(v as TokenAuthMethod)}
					disabled={change.isPending}
				>
					{authMethods.map((m) => {
						const id = `token-auth-method-${m.value}`;
						return (
							<Field key={m.value} orientation="horizontal">
								<RadioGroupItem
									id={id}
									value={m.value}
									disabled={m.value === "private_key_jwt" && keyless}
								/>
								<FieldContent>
									<FieldLabel htmlFor={id} className="font-normal">
										{m.label}
									</FieldLabel>
									<FieldDescription>
										{m.help}
										{m.value === "private_key_jwt" &&
											keyless &&
											" 需先登记并保存公钥。"}
									</FieldDescription>
								</FieldContent>
							</Field>
						);
					})}
				</RadioGroup>
			</FieldSet>
			{app.tokenAuthMethod === "client_secret_basic" && (
				<ClientSecret app={app} editable={editable} issued={issued} />
			)}
			<form.Field name="jwks">
				{(field) => (
					<FormField
						field={field}
						label="应用公钥"
						help="JWKS 格式，仅含公钥：RSA（至少 2048 位）或 EC P-256，kid 不能重复，最多 5 把。"
					>
						{(control) => (
							<Textarea
								{...control}
								rows={8}
								className="font-mono text-xs"
								placeholder='{"keys": [...]}'
							/>
						)}
					</FormField>
				)}
			</form.Field>
			<ConfirmDialog
				open={asked !== null}
				onOpenChange={(open) => !open && setAsked(null)}
				title={toKeys ? "切换到私钥签名？" : "切换回共享密钥？"}
				action={toKeys ? "切换到私钥签名" : "切换并生成 secret"}
				destructive={toKeys}
				onConfirm={() => {
					if (asked) {
						change.mutate(asked);
					}
					setAsked(null);
				}}
			>
				{toKeys
					? "当前 client secret 将立即失效，请先让后端改用私钥签名。"
					: "将生成新的 client secret，仅显示一次。私钥签名将不再可用，已登记的公钥保留。"}
			</ConfirmDialog>
		</Section>
	);
}
