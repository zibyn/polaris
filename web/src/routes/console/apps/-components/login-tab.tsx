import { revalidateLogic, useForm } from "@tanstack/react-form";
import { ChevronRight } from "lucide-react";
import { FormField, saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import {
	Collapsible,
	CollapsibleContent,
	CollapsibleTrigger,
} from "#/components/ui/collapsible";
import { Input } from "#/components/ui/input";
import { Slider } from "#/components/ui/slider";
import { Switch } from "#/components/ui/switch";
import { Textarea } from "#/components/ui/textarea";
import { loginSchema } from "#/lib/apps";
import { lines } from "#/lib/onboarding";
import { useSaveApplication } from "#/lib/queries";
import type { TabProps } from "./tabs";

const day = 86400;

export function LoginTab({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	const form = useForm({
		defaultValues: {
			redirectUris: app.redirectUris.join("\n"),
			postLogoutRedirectUris: app.postLogoutRedirectUris.join("\n"),
			homeUrl: app.homeUrl ?? "",
			idleDays: app.sessionIdleTimeout
				? `${app.sessionIdleTimeout / day}`
				: "0",
			maxDays: app.sessionMaxLifetime ? `${app.sessionMaxLifetime / day}` : "0",
			refreshTokens: app.refreshTokens,
		},
		validationLogic: revalidateLogic(),
		validators: { onDynamic: loginSchema },
		onSubmit: ({ value }) =>
			save.mutate(
				{
					redirectUris: lines(value.redirectUris),
					postLogoutRedirectUris: lines(value.postLogoutRedirectUris),
					homeUrl: value.homeUrl.trim(),
					sessionIdleTimeout: Number(value.idleDays.trim() || 0) * day,
					sessionMaxLifetime: Number(value.maxDays.trim() || 0) * day,
					refreshTokens: value.refreshTokens,
				},
				{ onSuccess: saved },
			),
	});
	return (
		<Section
			title="登录跳转"
			editable={editable}
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			<form.Field name="redirectUris">
				{(field) => (
					<FormField
						field={field}
						label="回调地址"
						en="redirect URI"
						help="登录完成后跳转回应用的地址，仅允许此处登记的地址。"
					>
						{(control) => (
							<Textarea
								{...control}
								className="font-mono"
								placeholder="每行一个，如 https://shop.example.com/callback"
							/>
						)}
					</FormField>
				)}
			</form.Field>
			{/* keepMounted: a folded field's error still shows when unfolded. */}
			<Collapsible>
				<CollapsibleTrigger className="flex items-center gap-1 font-medium text-[13px] [&[data-panel-open]>svg]:rotate-90">
					<ChevronRight className="size-4 transition-transform" />
					高级
				</CollapsibleTrigger>
				<CollapsibleContent keepMounted className="mt-6 space-y-6">
					<form.Field name="postLogoutRedirectUris">
						{(field) => (
							<FormField
								field={field}
								label="退出后跳转地址"
								en="post-logout redirect URI"
								help="用户退出登录后跳转的地址，仅允许此处登记的地址。"
							>
								{(control) => (
									<Textarea
										{...control}
										className="font-mono"
										placeholder="每行一个，如 https://shop.example.com"
									/>
								)}
							</FormField>
						)}
					</form.Field>
					<form.Field name="homeUrl">
						{(field) => (
							<FormField
								field={field}
								label="首页地址"
								en="home URL"
								help="账号中心通过 /account?client_id= 打开时，显示「返回」链接回到这里。留空则不显示。"
							>
								{(control) => (
									<Input
										{...control}
										className="font-mono"
										placeholder="https://shop.example.com"
									/>
								)}
							</FormField>
						)}
					</form.Field>
					<form.Field name="refreshTokens">
						{(field) => (
							<FormField
								field={field}
								label="允许 App 保持登录"
								en="签发 refresh token，每次刷新都给会话续期"
								help="开启后，App 可在后台续期会话；关闭后约 10 分钟需重新登录。"
							>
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
					<form.Field name="idleDays">
						{(field) => {
							const days = Number(field.state.value) || 0;
							return (
								<FormField
									field={field}
									label="闲置多久需重新登录"
									help="闲置超过该天数需重新登录。0 为默认值（无后端 90 天，有后端 30 天）。仅对之后新登录的会话生效。"
								>
									{(control) => (
										<div className="flex max-w-md items-center gap-4">
											<Slider
												min={0}
												max={365}
												step={1}
												value={[days]}
												disabled={!editable}
												aria-label="闲置天数"
												onValueChange={(v) =>
													field.handleChange(
														String(Array.isArray(v) ? v[0] : v),
													)
												}
											/>
											<Input
												{...control}
												type="number"
												min={0}
												max={365}
												className="w-20"
											/>
											<span className="shrink-0 text-sm">天</span>
										</div>
									)}
								</FormField>
							);
						}}
					</form.Field>
					<form.Field name="maxDays">
						{(field) => {
							const days = Number(field.state.value) || 0;
							return (
								<FormField
									field={field}
									label="最长多久需重新登录"
									help="自上次登录或重新验证身份起算，到期需重新登录。0 为默认值（App 180 天，浏览器 90 天）。仅对之后新登录的会话生效。"
								>
									{(control) => (
										<div className="flex max-w-md items-center gap-4">
											<Slider
												min={0}
												max={365}
												step={1}
												value={[days]}
												disabled={!editable}
												aria-label="最长天数"
												onValueChange={(v) =>
													field.handleChange(
														String(Array.isArray(v) ? v[0] : v),
													)
												}
											/>
											<Input
												{...control}
												type="number"
												min={0}
												max={365}
												className="w-20"
											/>
											<span className="shrink-0 text-sm">天</span>
										</div>
									)}
								</FormField>
							);
						}}
					</form.Field>
				</CollapsibleContent>
			</Collapsible>
		</Section>
	);
}
