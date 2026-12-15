import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed, saved } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { Button } from "#/components/ui/button";
import {
	otherFactors,
	type TwoFactorAction,
	twoFactorActions,
} from "#/lib/account";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { AccountMe, TOTPSetup } from "#/lib/api-types";
import { CodeFactor } from "./code-factor";
import { EnableTwoFactor } from "./enable-two-factor";
import type { Guard } from "./guard";
import { Muted } from "./muted";
import { RecoveryCodes } from "./recovery-codes";

// TwoFactor turns 两步验证 on (with a Passkey or a TOTP) and off, adds or
// removes the TOTP, and replaces the recovery codes.
export function TwoFactor({ me, guard }: { me: AccountMe; guard: Guard }) {
	const queryClient = useQueryClient();
	const [codes, setCodes] = useState<string[] | null>(null);
	const [disabling, setDisabling] = useState(false);
	const [removingTOTP, setRemovingTOTP] = useState(false);
	const begin = useMutation({
		mutationFn: () => api<TOTPSetup>("/2fa/totp", { method: "POST" }),
		onError: failed(
			me.twoFactor.enabled ? "添加验证器失败" : "开启两步验证失败",
		),
	});
	const enable = useMutation({
		mutationFn: () =>
			api<{ recoveryCodes: string[] }>("/2fa", { method: "POST" }),
		onSuccess: async (r) => {
			setCodes(r.recoveryCodes);
			await invalidateAccountMe(queryClient);
		},
		onError: failed("开启两步验证失败"),
	});
	const removeTOTP = useMutation({
		mutationFn: () => api("/2fa/totp", { method: "DELETE" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed("移除验证器失败"),
	});
	const regenerate = useMutation({
		mutationFn: () =>
			api<{ recoveryCodes: string[] }>("/2fa/recovery-codes", {
				method: "POST",
			}),
		onSuccess: async (r) => {
			setCodes(r.recoveryCodes);
			await invalidateAccountMe(queryClient);
		},
		onError: failed("重新生成恢复码失败"),
	});
	const disable = useMutation({
		mutationFn: () => api("/2fa", { method: "DELETE" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed("关闭两步验证失败"),
	});
	const { enabled, recoveryCodesLeft, factors } = me.twoFactor;
	const totp = factors.totp.usable;
	const others = otherFactors(factors);
	const buttons: Record<
		TwoFactorAction,
		{ label: string; pending: boolean; run: () => void }
	> = {
		enable: {
			label:
				others.join() === "Passkey" ? "用 Passkey 开启" : "用已添加的方式开启",
			pending: enable.isPending,
			run: () => enable.mutate(),
		},
		"enable-totp": {
			label: others.length > 0 ? "用验证器开启" : "开启",
			pending: begin.isPending,
			run: () => begin.mutate(),
		},
		"add-totp": {
			label: "添加验证器",
			pending: begin.isPending,
			run: () => begin.mutate(),
		},
		"remove-totp": {
			label: "移除验证器",
			pending: removeTOTP.isPending,
			run: () => setRemovingTOTP(true),
		},
		regenerate: {
			label: "重新生成恢复码",
			pending: regenerate.isPending,
			run: () => regenerate.mutate(),
		},
		disable: {
			label: "关闭",
			pending: disable.isPending,
			run: () => setDisabling(true),
		},
	};
	return (
		<>
			<PropRow
				label="两步验证"
				hint={
					enabled
						? [
								totp && "验证器",
								...others,
								`剩余 ${recoveryCodesLeft} 个恢复码`,
							]
								.filter(Boolean)
								.join(" · ")
						: "开启后，验证码或密码登录还需验证器、Passkey 或另一渠道的验证码"
				}
				actions={twoFactorActions(me).map((a) => (
					<Button
						key={a}
						variant="ghost"
						size="sm"
						disabled={buttons[a].pending}
						onClick={() => guard(buttons[a].run)}
					>
						{buttons[a].label}
					</Button>
				))}
			>
				{enabled ? "已开启" : <Muted>未开启</Muted>}
			</PropRow>
			{begin.data && (
				<EnableTwoFactor
					setup={begin.data}
					adding={enabled}
					onClose={() => begin.reset()}
					onEnabled={(codes) => {
						begin.reset();
						// Added to 两步验证 already on: the recovery codes stay.
						if (codes.length > 0) setCodes(codes);
						else saved();
					}}
				/>
			)}
			{codes && <RecoveryCodes codes={codes} onClose={() => setCodes(null)} />}
			<ConfirmDialog
				open={disabling}
				onOpenChange={setDisabling}
				title="关闭两步验证？"
				action="关闭两步验证"
				onConfirm={() => disable.mutate()}
			>
				验证器中的条目和所有恢复码将失效，Passkey 保留，其他设备不会下线。
			</ConfirmDialog>
			<ConfirmDialog
				open={removingTOTP}
				onOpenChange={setRemovingTOTP}
				title="移除验证器？"
				action="移除验证器"
				onConfirm={() => removeTOTP.mutate()}
			>
				{`验证器中的条目将失效，两步验证仍开着，用${others.join("、")}或恢复码完成。`}
			</ConfirmDialog>
			{me.identifiers.map(
				(id) =>
					id.kind !== "username" && (
						<CodeFactor
							key={id.kind}
							kind={id.kind}
							value={id.value}
							me={me}
							guard={guard}
						/>
					),
			)}
		</>
	);
}
