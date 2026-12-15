import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import { lastCodeFactorNote } from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { AccountMe } from "#/lib/api-types";
import type { Guard } from "./guard";
import { Muted } from "./muted";

// CodeFactor adds the User's phone number or email as a second factor, or
// removes it (ADR 0038). Adding sends no code: the Identifier is verified.
export function CodeFactor({
	kind,
	value,
	me,
	guard,
}: {
	kind: "phone" | "email";
	value: string;
	me: AccountMe;
	guard: Guard;
}) {
	const queryClient = useQueryClient();
	const [adding, setAdding] = useState(false);
	const [blocked, setBlocked] = useState<string>();
	const added =
		kind === "phone"
			? me.twoFactor.factors.sms.added
			: me.twoFactor.factors.email.added;
	const name = kind === "phone" ? "短信验证" : "邮箱验证";
	const change = useMutation({
		mutationFn: () =>
			api(`/2fa/identifiers/${kind}`, { method: added ? "DELETE" : "PUT" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed(added ? `移除${name}失败` : `添加${name}失败`),
	});
	const run = () => {
		if (!added) return setAdding(true);
		const note = lastCodeFactorNote(me, kind);
		if (note) return setBlocked(note);
		change.mutate();
	};
	return (
		<>
			<PropRow
				label={name}
				hint={`验证码发到 ${value}`}
				actions={
					<Button
						variant="ghost"
						size="sm"
						disabled={change.isPending}
						onClick={() => guard(run)}
					>
						{added ? "移除" : "添加"}
					</Button>
				}
			>
				{added ? "已添加" : <Muted>未添加</Muted>}
			</PropRow>
			<ConfirmDialog
				open={adding}
				onOpenChange={setAdding}
				title={`添加${name}？`}
				action={`添加${name}`}
				destructive={false}
				onConfirm={() => change.mutate()}
			>
				{`两步验证时可以把验证码发到 ${value}。短信和邮件验证码比验证器、Passkey 更容易被截获，建议同时添加验证器或 Passkey。用${kind === "phone" ? "短信" : "邮箱"}验证码登录时，第二步不提供这一种。`}
			</ConfirmDialog>
			<ConfirmDialog
				open={blocked !== undefined}
				onOpenChange={(open) => !open && setBlocked(undefined)}
				title={`不能移除${name}`}
			>
				{blocked}
			</ConfirmDialog>
		</>
	);
}
