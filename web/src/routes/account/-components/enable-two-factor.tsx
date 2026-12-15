import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { encode } from "uqr";
import { CopyButton } from "#/components/copy-button";
import { FormError, FormField } from "#/components/form";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { totpSchema } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { TOTPSetup } from "#/lib/api-types";

// EnableTwoFactor adds the new TOTP to an authenticator, by QR code or by
// copying the key, and turns 两步验证 on with one of its codes.
export function EnableTwoFactor({
	setup,
	adding,
	onClose,
	onEnabled,
}: {
	setup: TOTPSetup;
	// 两步验证 is on already (by a Passkey): the TOTP joins it.
	adding: boolean;
	onClose: () => void;
	onEnabled: (recoveryCodes: string[]) => void;
}) {
	const queryClient = useQueryClient();
	const confirm = useMutation({
		mutationFn: (code: string) =>
			api<{ recoveryCodes: string[] }>("/2fa/totp/confirm", {
				method: "POST",
				body: { code },
			}),
		onSuccess: async (r) => {
			await invalidateAccountMe(queryClient);
			onEnabled(r.recoveryCodes);
		},
	});
	const form = useForm({
		defaultValues: { code: "" },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: totpSchema },
		onSubmit: ({ value }) => confirm.mutate(value.code.trim()),
	});
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>{adding ? "添加验证器" : "开启两步验证"}</DialogTitle>
				<DialogDescription>
					用验证器 App 扫描二维码，或复制密钥手动添加。
				</DialogDescription>
				<QRCode value={setup.uri} className="mx-auto size-44" />
				<div className="flex items-center gap-2">
					<code className="min-w-0 flex-1 break-all rounded-md bg-muted px-2 py-1.5 font-mono text-xs">
						{setup.secret}
					</code>
					<CopyButton value={setup.secret} />
				</div>
				<form
					noValidate
					className="space-y-3"
					onSubmit={(e) => {
						e.preventDefault();
						form.handleSubmit();
					}}
				>
					<form.Field name="code">
						{(field) => (
							<FormField field={field} label="验证器中的 6 位数字">
								{(control) => (
									<Input
										{...control}
										inputMode="numeric"
										autoComplete="one-time-code"
										placeholder="123456"
									/>
								)}
							</FormField>
						)}
					</form.Field>
					<FormError error={confirm.error} />
					<div className="flex justify-end">
						<Button type="submit" disabled={confirm.isPending}>
							{adding ? "确认添加" : "确认开启"}
						</Button>
					</div>
				</form>
			</DialogContent>
		</Dialog>
	);
}

// QRCode draws text as a QR code, dark on white whatever the theme, so
// any camera reads it.
function QRCode({ value, className }: { value: string; className?: string }) {
	const { data } = encode(value, { border: 2 });
	const d = data
		.flatMap((row, y) =>
			row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : "")),
		)
		.join("");
	return (
		<svg
			viewBox={`0 0 ${data.length} ${data.length}`}
			className={className}
			role="img"
			aria-label="两步验证二维码"
			shapeRendering="crispEdges"
		>
			<rect width={data.length} height={data.length} fill="white" />
			<path d={d} fill="black" />
		</svg>
	);
}
