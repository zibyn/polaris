import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { FormSheet } from "#/components/form-sheet";
import { ItemList } from "#/components/item-list";
import { Section } from "#/components/section";
import { Badge } from "#/components/ui/badge";
import { Button } from "#/components/ui/button";
import {
	Empty,
	EmptyContent,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "#/components/ui/empty";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import type { UserDetail } from "#/lib/api-types";
import { granted, toggled } from "#/lib/apis";
import { apisQuery, rolesQuery } from "#/lib/queries";
import { managementAPI } from "#/lib/users";
import { useCan } from "#/routes/console/route";
import { AssignRoles } from "./assign-roles";
import { useSetRoles } from "./use-set-roles";

// RoleAssignment is the 角色 tab: the Roles the User holds, each taken back
// on its own; 分配角色 picks an API resource, then its Roles; and the
// Permissions they add up to. Management API Roles need admin-roles:assign.
export function RoleAssignment({ user }: { user: UserDetail }) {
	const can = useCan();
	const { roles } = useSuspenseQuery(rolesQuery).data;
	// Permissions come with the API resources, behind applications:read.
	const apis = useQuery({ ...apisQuery, enabled: can("applications:read") })
		.data?.apis;
	const remove = useSetRoles(user.sub);
	const [assigning, setAssigning] = useState(false);
	const mayAssign = (apiID: string) =>
		can(apiID === managementAPI ? "admin-roles:assign" : "roles:assign");
	const heldOn = (apiID: string) =>
		user.roles.filter((r) => r.api === apiID).map((r) => r.key);
	const apiName = (apiID: string) =>
		roles.find((r) => r.api === apiID)?.apiName ?? apiID;
	const assignable = [...new Set(roles.map((r) => r.api))].filter(mayAssign);
	// Only the built-in Management API Roles: nothing of the reader's own.
	const noOwnRoles = roles.every((r) => r.api === managementAPI);
	const toAPIs = noOwnRoles && can("applications:read") && (
		<Link
			to="/console/apis"
			className="rounded-sm text-primary-ink text-sm hover:underline"
		>
			去「API 资源」添加角色
		</Link>
	);
	const assign = assignable.length > 0 && (
		<Button size="sm" onClick={() => setAssigning(true)}>
			分配角色
		</Button>
	);
	const heldAPIs = [...new Set(user.roles.map((r) => r.api))];
	return (
		<div className="space-y-4">
			<Section
				title="角色"
				intro="权限变更在 access token 过期后生效（最长 10 分钟）。"
				actions={
					user.roles.length > 0 && (
						<>
							{toAPIs}
							{assign}
						</>
					)
				}
			>
				{user.roles.length === 0 ? (
					<Empty className="border">
						<EmptyHeader>
							<EmptyTitle>没有角色</EmptyTitle>
							<EmptyDescription>用户当前没有任何权限。</EmptyDescription>
						</EmptyHeader>
						<EmptyContent>
							{can("roles:assign") ? (
								<>
									{assign}
									{toAPIs}
								</>
							) : (
								<span className="text-muted-foreground">
									需要「管理员」角色才能分配角色。
								</span>
							)}
						</EmptyContent>
					</Empty>
				) : (
					<ItemList>
						{user.roles.map((r) => (
							<Item key={`${r.api}\n${r.key}`}>
								<ItemContent>
									<ItemTitle>
										{r.name}
										<span className="font-mono font-normal text-muted-foreground text-xs">
											{r.key}
										</span>
									</ItemTitle>
									<ItemDescription className="text-xs">
										{apiName(r.api)}
									</ItemDescription>
								</ItemContent>
								{mayAssign(r.api) && (
									<ItemActions>
										<ConfirmDialog
											trigger={
												<Button
													size="sm"
													variant="ghost"
													disabled={remove.isPending}
												>
													移除
												</Button>
											}
											title={`收回角色「${r.name}」？`}
											action="收回角色"
											onConfirm={() =>
												remove.mutate(
													{
														api: r.api,
														roles: toggled(heldOn(r.api), [r.key], false),
													},
													{ onError: failed("收回角色失败") },
												)
											}
										>
											用户将失去该角色带来的权限，在「{apiName(r.api)}
											」上的其他角色不受影响。
										</ConfirmDialog>
									</ItemActions>
								)}
							</Item>
						))}
					</ItemList>
				)}
			</Section>
			{apis && heldAPIs.length > 0 && (
				<Section
					title="有效权限"
					intro="所持角色的权限并集，按 API 资源分别写入 access token 的 entitlements。"
				>
					<div className="space-y-4">
						{heldAPIs.map((apiID) => {
							const def = apis.find((a) => a.identifier === apiID);
							const keys = def ? granted(def.roles, heldOn(apiID)) : [];
							return (
								<div key={apiID} className="space-y-2">
									<p className="text-[13px] text-muted-foreground">
										{apiName(apiID)}
									</p>
									{keys.length === 0 ? (
										<p className="text-sm">所持角色没有任何权限。</p>
									) : (
										<div className="flex flex-wrap gap-1.5">
											{keys.map((k) => (
												<Badge key={k} variant="outline">
													{def?.permissions.find((p) => p.key === k)?.name}
													<span className="font-mono text-muted-foreground">
														{k}
													</span>
												</Badge>
											))}
										</div>
									)}
								</div>
							);
						})}
					</div>
				</Section>
			)}
			<FormSheet
				open={assigning}
				onOpenChange={setAssigning}
				title="分配角色"
				description="选择 API 资源，再勾选角色；该 API 资源上未勾选的角色会被收回。"
			>
				{assigning && (
					<AssignRoles
						sub={user.sub}
						apis={assignable}
						roles={roles}
						heldOn={heldOn}
						onDone={() => setAssigning(false)}
					/>
				)}
			</FormSheet>
		</div>
	);
}
