import { revalidateLogic, useForm, useStore } from "@tanstack/react-form";
import { FormField, saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import { Alert, AlertDescription } from "#/components/ui/alert";
import { Input } from "#/components/ui/input";
import { backchannelSchema, webhookSchema } from "#/lib/apps";
import { formatDate } from "#/lib/format";
import { useSaveApplication } from "#/lib/queries";
import type { TabProps } from "./tabs";

// NotifyTab is where an Application's back end hears about Users: a web
// Application's 退出通知 (ADR 0022) and every Application's 用户删除通知,
// saved together.
export function NotifyTab({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	const secretSet = !!app.webhookSecretUpdatedAt;
	const backchannel = app.type === "confidential";
	const form = useForm({
		defaultValues: {
			backchannelLogoutUri: app.backchannelLogoutUri ?? "",
			webhookUrl: app.webhookUrl ?? "",
			webhookSecret: "",
		},
		validationLogic: revalidateLogic(),
		validators: {
			onDynamic: webhookSchema(secretSet).and(backchannelSchema),
		},
		onSubmit: ({ value }) =>
			save.mutate(
				{
					...(backchannel && {
						backchannelLogoutUri: value.backchannelLogoutUri.trim(),
					}),
					webhookUrl: value.webhookUrl.trim(),
					webhookSecret: value.webhookSecret || undefined,
				},
				{
					onSuccess: () => {
						form.setFieldValue("webhookSecret", "");
						saved();
					},
				},
			),
	});
	const url = useStore(form.store, (s) => s.values.webhookUrl.trim());
	return (
		<Section
			title="通知"
			editable={editable}
			intro="向应用后端发送用户相关的通知，地址留空则不发送。"
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			{backchannel && (
				<form.Field name="backchannelLogoutUri">
					{(field) => (
						<FormField
							field={field}
							label="退出通知地址"
							en="backchannel_logout_uri"
							help="用户退出登录、被下线、禁用或删除时，发送 OIDC Back-Channel Logout 通知。需能从认证服务访问。"
						>
							{(control) => (
								<Input
									{...control}
									type="url"
									className="font-mono"
									placeholder="https://shop.example.com/backchannel-logout"
								/>
							)}
						</FormField>
					)}
				</form.Field>
			)}
			<form.Field name="webhookUrl">
				{(field) => (
					<FormField
						field={field}
						label="用户删除通知地址"
						help="用户被删除或注销账号时发送通知。需能从公网访问。"
					>
						{(control) => (
							<Input
								{...control}
								type="url"
								className="font-mono"
								placeholder="https://shop.example.com/hooks/polaris"
							/>
						)}
					</FormField>
				)}
			</form.Field>
			{!url && secretSet && (
				<Alert variant="warning">
					<AlertDescription>保存后 Webhook 密钥会一并清除。</AlertDescription>
				</Alert>
			)}
			<form.Field name="webhookSecret">
				{(field) => (
					<FormField
						field={field}
						label="Webhook 密钥"
						help="用于验证用户删除通知的来源。填写用户删除通知地址时必填。"
					>
						{(control) => (
							<>
								{secretSet && (
									<p className="text-muted-foreground text-sm">
										已设置 · 更新于{" "}
										{formatDate(app.webhookSecretUpdatedAt ?? "")}
									</p>
								)}
								<Input
									{...control}
									type="password"
									autoComplete="new-password"
									placeholder="随机字符串，如 whsec_ 开头的格式"
								/>
							</>
						)}
					</FormField>
				)}
			</form.Field>
		</Section>
	);
}
