import { revalidateLogic, useForm } from "@tanstack/react-form";
import { FormField, saved } from "#/components/form";
import { SaveBar, Section } from "#/components/section";
import { Textarea } from "#/components/ui/textarea";
import { androidApps, androidLines, nativeSchema } from "#/lib/apps";
import { lines } from "#/lib/onboarding";
import { useSaveApplication } from "#/lib/queries";
import type { TabProps } from "./tabs";

// fingerprintHint is what a SHA-256 certificate fingerprint looks like in
// the Android App textarea.
const fingerprintHint =
	"14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5";

// NativeApps is the 原生 App 关联 section: what makes iOS and Android
// allow this domain's Passkeys and password autofill in the App. Only
// 无后端应用 have it; a web Application is never a native App.
export function NativeApps({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	const form = useForm({
		defaultValues: {
			apple: app.appleAppIds.join("\n"),
			android: androidLines(app.androidApps),
		},
		validationLogic: revalidateLogic(),
		validators: { onDynamic: nativeSchema },
		onSubmit: ({ value }) =>
			save.mutate(
				{
					appleAppIds: lines(value.apple),
					androidApps: androidApps(value.android),
				},
				{ onSuccess: saved },
			),
	});
	return (
		<Section
			title="原生 App 关联"
			intro="登记后，这些 iOS 和 Android 应用可使用本域名的 Passkey 和密码自动填充，保存后立即生效。"
			editable={editable}
			form={form}
			footer={editable && <SaveBar save={save} />}
		>
			<form.Field name="apple">
				{(field) => (
					<FormField
						field={field}
						label="iOS App"
						en="Team ID.Bundle ID"
						help="见 Apple 开发者后台的 Membership 和 Identifiers 页面。"
					>
						{(control) => (
							<Textarea
								{...control}
								className="font-mono"
								placeholder="每行一个，如 ABCDE12345.com.example.app"
							/>
						)}
					</FormField>
				)}
			</form.Field>
			<form.Field name="android">
				{(field) => (
					<FormField
						field={field}
						label="Android App"
						en="包名 + SHA-256 签名指纹"
						help="可用 gradlew signingReport 查看签名指纹。"
					>
						{(control) => (
							<Textarea
								{...control}
								className="font-mono"
								placeholder={`每行一个，包名后接指纹（多个用空格分隔），如 com.example.app ${fingerprintHint}`}
							/>
						)}
					</FormField>
				)}
			</form.Field>
		</Section>
	);
}
