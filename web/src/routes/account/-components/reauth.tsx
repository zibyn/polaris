import { revalidateLogic, useForm } from "@tanstack/react-form";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { FormError, FormField } from "#/components/form";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import {
	type ReauthChoice,
	type ReauthMethod,
	reauthChoices,
	reauthMethods,
	reauthSchema,
} from "#/lib/account";
import { APIError, api } from "#/lib/account-api";
import type { AccountMe } from "#/lib/api-types";
import { kindName } from "#/lib/labels";
import {
	type AssertionOptions,
	getPasskey,
	passkeySupported,
} from "#/lib/passkey";
import { toProvider } from "./to-provider";

// Reauth proves the User again with a Passkey, a code to one of their
// Identifiers, their password, or — with 两步验证 on — a TOTP, recovery
// code, or a code to the phone number or email added as a factor.
export function Reauth({
	me,
	open,
	onClose,
	onDone,
}: {
	me: AccountMe;
	open: boolean;
	onClose: () => void;
	onDone: () => void;
}) {
	const twoFactor = me.twoFactor.enabled;
	const choices = reauthChoices(me, passkeySupported);
	// A Provider the User bound signs them in afresh, without 两步验证.
	const viaProvider = twoFactor
		? []
		: me.externalIdentities.filter((x) => x.enabled);
	const leave = useMutation({
		mutationFn: (id: string) => toProvider(id, "reauth"),
	});
	const [method, setMethod] = useState<ReauthChoice | undefined>();
	const current =
		method && (choices.includes(method) || (twoFactor && method === "recovery"))
			? method
			: choices[0];
	const byPasskey = current === "passkey";
	// The method whose secret the form checks, where there is one; the
	// Passkey branch never reads it.
	const secretMethod: ReauthMethod =
		current && current !== "passkey" ? current : "password";
	const byCode = current === "phone" || current === "email";
	const [sent, setSent] = useState(false);
	const pick = (m: ReauthChoice) => {
		setMethod(m);
		setSent(false);
		form.reset();
	};
	const send = useMutation({
		mutationFn: () =>
			api("/reauth/code", { method: "POST", body: { kind: current } }),
		onSuccess: () => setSent(true),
	});
	const verify = useMutation({
		mutationFn: (secret: string) =>
			api("/reauth", {
				method: "POST",
				body: reauthMethods[secretMethod].body(secret),
			}),
		onSuccess: () => {
			form.reset();
			setSent(false);
			onDone();
		},
	});
	// The Passkey ceremony: options naming the User's own Passkeys, then the
	// assertion the API checks.
	const authenticate = useMutation({
		mutationFn: async () => {
			const { options } = await api<{ options: AssertionOptions }>(
				"/reauth/passkey",
				{ method: "POST" },
			);
			const assertion = await getPasskey(options);
			return api("/reauth", {
				method: "POST",
				body: { passkey: JSON.stringify(assertion) },
			});
		},
		onSuccess: onDone,
	});
	const form = useForm({
		defaultValues: { secret: "" },
		validationLogic: revalidateLogic(),
		validators: {
			onDynamic: reauthSchema(secretMethod, sent),
		},
		onSubmit: ({ value }) =>
			byCode && !sent ? send.mutate() : verify.mutate(value.secret),
	});
	const error = send.error ?? verify.error ?? authenticate.error ?? leave.error;
	const target = me.identifiers.find((i) => i.kind === current)?.value;
	return (
		<Dialog open={open} onOpenChange={(o) => !o && onClose()}>
			<DialogContent>
				<DialogTitle>请重新验证身份</DialogTitle>
				<DialogDescription>
					换绑、解绑、两步验证、导出和注销前需验证身份，10 分钟内有效。
				</DialogDescription>
				{choices.length > 1 && (
					<div className="flex flex-wrap gap-2">
						{choices.map((m) => (
							<Button
								key={m}
								size="sm"
								variant={m === current ? "secondary" : "ghost"}
								onClick={() => pick(m)}
							>
								{choiceLabel(m)}
							</Button>
						))}
					</div>
				)}
				{current === undefined ? (
					viaProvider.length === 0 && <p>没有可用的验证方式，请联系管理员。</p>
				) : byPasskey ? (
					<div className="space-y-3">
						<p className="text-muted-foreground">
							使用本设备或密码管理器中的 Passkey 验证。
						</p>
						<FormError error={error} />
						<Button
							type="button"
							disabled={authenticate.isPending}
							onClick={() => authenticate.mutate()}
						>
							使用 Passkey 验证
						</Button>
					</div>
				) : (
					<form
						noValidate
						className="space-y-3"
						onSubmit={(e) => {
							e.preventDefault();
							form.handleSubmit();
						}}
					>
						{byCode && (
							<p className="text-muted-foreground">验证码将发送到 {target}</p>
						)}
						{(!byCode || sent) && (
							<form.Field name="secret">
								{(field) => (
									<FormField
										field={field}
										label={reauthMethods[secretMethod].label}
									>
										{(control) => (
											<Input
												{...control}
												{...reauthMethods[secretMethod].input}
											/>
										)}
									</FormField>
								)}
							</form.Field>
						)}
						<FormError
							error={
								error instanceof APIError && error.status === 403
									? new Error("请重新验证")
									: error
							}
						/>
						<div className="flex justify-end gap-2">
							{twoFactor && me.twoFactor.factors.totp.usable && !byCode && (
								<Button
									type="button"
									variant="ghost"
									onClick={() => pick(current === "totp" ? "recovery" : "totp")}
								>
									{current === "totp" ? "使用恢复码" : "使用验证器"}
								</Button>
							)}
							<Button
								type="submit"
								disabled={send.isPending || verify.isPending}
							>
								{byCode && !sent ? "发送验证码" : "验证"}
							</Button>
						</div>
					</form>
				)}
				{viaProvider.length > 0 && (
					<div className="flex flex-wrap gap-2">
						{viaProvider.map((x) => (
							<Button
								key={x.provider}
								variant="outline"
								size="sm"
								disabled={leave.isPending}
								onClick={() => leave.mutate(x.provider)}
							>
								用 {x.name} 验证
							</Button>
						))}
					</div>
				)}
				{current === undefined && <FormError error={leave.error} />}
			</DialogContent>
		</Dialog>
	);
}

// choiceLabel is a reauthentication choice's button text.
function choiceLabel(m: ReauthChoice): string {
	switch (m) {
		case "passkey":
			return "Passkey";
		case "phone":
		case "email":
			return `${kindName[m]}验证码`;
		case "totp":
			return "验证器";
		case "recovery":
			return "恢复码";
		default:
			return "密码";
	}
}
