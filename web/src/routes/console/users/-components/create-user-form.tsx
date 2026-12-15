import { revalidateLogic, useForm, useStore } from "@tanstack/react-form";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { FormError, FormField } from "#/components/form";
import { FormSheet } from "#/components/form-sheet";
import { Button } from "#/components/ui/button";
import { FieldSet } from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "#/components/ui/select";
import type { UserDetail } from "#/lib/api-types";
import { api } from "#/lib/console-api";
import { invalidateUsers } from "#/lib/queries";
import { createUserSchema, type WayIn, wayName, waysIn } from "#/lib/users";
import { PasswordLoginNotice, usePasswordLoginOff } from "./password-login";

// wayHelp is what each way in is, said under the choice.
const wayHelp: Record<WayIn, string> = {
	password: "用户首次登录时需修改密码。",
	invite: "向该邮箱发送设置密码链接，7 天内有效。",
};

// CreateUserForm opens one 待激活 account for an admin to hand over
// (ADR 0016), either with an initial password they pass on themselves or
// with a 注册邀请 that lets the User set their own. It is the page's form
// and the users list's drawer, so the two cannot drift.
export function CreateUserForm() {
	const off = usePasswordLoginOff();
	const client = useQueryClient();
	const navigate = useNavigate();
	const save = useMutation({
		mutationFn: (v: { identifier: string; way: WayIn; password: string }) =>
			api<UserDetail>("/users", {
				method: "POST",
				body:
					v.way === "invite"
						? { identifier: v.identifier.trim(), invite: true }
						: { identifier: v.identifier.trim(), password: v.password },
			}),
		onSuccess: async (user) => {
			await invalidateUsers(client);
			navigate({ to: "/console/users/$sub", params: { sub: user.sub } });
		},
	});
	const form = useForm({
		defaultValues: { identifier: "", way: "password" as WayIn, password: "" },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: createUserSchema },
		onSubmit: ({ value }) => save.mutate(value),
	});
	const way = useStore(form.store, (s) => s.values.way);
	return (
		<form
			noValidate
			className="flex flex-col gap-6"
			onSubmit={(e) => {
				e.preventDefault();
				form.handleSubmit();
			}}
		>
			{off && (
				<PasswordLoginNotice detail="密码登录关闭时，新建账号无法登录。" />
			)}
			<FieldSet disabled={off} className="gap-6">
				<form.Field name="way">
					{(field) => (
						<FormField field={field} label="激活方式" help={wayHelp[way]}>
							{({ id, "aria-invalid": invalid }) => (
								<Select
									value={field.state.value}
									onValueChange={(v) => field.handleChange(v as WayIn)}
								>
									<SelectTrigger
										id={id}
										aria-invalid={invalid}
										className="w-full"
									>
										<SelectValue>{(v: WayIn) => wayName[v]}</SelectValue>
									</SelectTrigger>
									<SelectContent>
										{waysIn.map((w) => (
											<SelectItem key={w} value={w}>
												{wayName[w]}
											</SelectItem>
										))}
									</SelectContent>
								</Select>
							)}
						</FormField>
					)}
				</form.Field>
				<form.Field name="identifier">
					{(field) => (
						<FormField
							field={field}
							label="登录标识"
							help={
								way === "invite"
									? "仅支持邮箱，视为已验证。"
									: "手机号、邮箱或用户名。邮箱和手机号视为已验证。"
							}
						>
							{(control) => (
								<Input
									{...control}
									autoComplete="off"
									placeholder="如 alice@example.com"
								/>
							)}
						</FormField>
					)}
				</form.Field>
				{way === "password" && (
					<form.Field name="password">
						{(field) => (
							<FormField field={field} label="初始密码" help={wayHelp.password}>
								{(control) => (
									<Input
										{...control}
										type="password"
										autoComplete="new-password"
									/>
								)}
							</FormField>
						)}
					</form.Field>
				)}
			</FieldSet>
			<FormError error={save.error} />
			<Button
				type="submit"
				disabled={save.isPending || off}
				className="self-start"
			>
				创建用户
			</Button>
		</form>
	);
}

// CreateUserSheet is 创建用户 over the list, so the filters and the rows
// stay in view while the admin fills the form in.
export function CreateUserSheet({
	open,
	onOpenChange,
}: {
	open: boolean;
	onOpenChange: (open: boolean) => void;
}) {
	return (
		<FormSheet
			open={open}
			onOpenChange={onOpenChange}
			title="创建用户"
			description="用户设置密码前，账号为待激活状态。"
		>
			<CreateUserForm />
		</FormSheet>
	);
}
