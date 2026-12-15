import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { failed } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import { api } from "#/lib/account-api";
import { invalidateAccountMe } from "#/lib/account-queries";
import type { AccountMe } from "#/lib/api-types";
import type { Guard } from "./guard";
import { Muted } from "./muted";
import { Passkeys } from "./passkeys";
import { SetPassword } from "./set-password";
import { TwoFactor } from "./two-factor";

export function Security({ me, guard }: { me: AccountMe; guard: Guard }) {
	const queryClient = useQueryClient();
	const [editing, setEditing] = useState(false);
	const remove = useMutation({
		mutationFn: () => api("/password", { method: "DELETE" }),
		onSuccess: () => invalidateAccountMe(queryClient),
		onError: failed("删除密码失败"),
	});
	return (
		<Section title="安全" id="passkeys">
			<ItemList>
				{me.passwordAllowed && (
					<PropRow
						id="password"
						label="密码"
						hint={
							me.hasPassword ? "可与手机号、邮箱或用户名配合登录" : undefined
						}
						actions={
							<>
								{me.hasPassword && (
									<Button
										variant="ghost"
										size="sm"
										disabled={remove.isPending}
										onClick={() => guard(() => remove.mutate())}
									>
										删除
									</Button>
								)}
								<Button
									variant="ghost"
									size="sm"
									onClick={() => guard(() => setEditing(true))}
								>
									{me.hasPassword ? "修改" : "设置"}
								</Button>
							</>
						}
					>
						{me.hasPassword ? "已设置" : <Muted>未设置</Muted>}
					</PropRow>
				)}
				{me.passkeyLogin && <Passkeys me={me} guard={guard} />}
				<TwoFactor me={me} guard={guard} />
			</ItemList>
			{editing && <SetPassword onClose={() => setEditing(false)} />}
		</Section>
	);
}
