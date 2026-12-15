import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { DangerZone } from "#/components/section";
import { Button } from "#/components/ui/button";
import type { Application } from "#/lib/api-types";
import { api } from "#/lib/console-api";
import { invalidateApplications } from "#/lib/queries";

export function DeleteApplication({ app }: { app: Application }) {
	const client = useQueryClient();
	const navigate = useNavigate();
	const remove = useMutation({
		mutationFn: () =>
			api(`/applications/${app.clientId}`, { method: "DELETE" }),
		onSuccess: async () => {
			await navigate({ to: "/console/apps" });
			await invalidateApplications(client);
		},
		onError: failed("删除应用失败"),
	});
	return (
		<DangerZone title="删除应用">
			<p className="text-sm">删除后，用户无法再通过该应用登录。</p>
			<ConfirmDialog
				trigger={
					<Button
						type="button"
						variant="destructive"
						disabled={remove.isPending}
					>
						删除应用
					</Button>
				}
				title={`删除「${app.name}」？`}
				action="删除应用"
				onConfirm={() => remove.mutate()}
			>
				用户将无法再通过该应用登录。此操作无法撤销。
			</ConfirmDialog>
		</DangerZone>
	);
}
