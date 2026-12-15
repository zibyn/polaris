import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { PropRow } from "#/components/item-list";
import { Alert, AlertDescription } from "#/components/ui/alert";
import { Button } from "#/components/ui/button";
import { api } from "#/lib/console-api";
import { invalidateApplications } from "#/lib/queries";
import type { TabProps } from "./tabs";

export function ClientSecret({
	app,
	editable,
	issued,
}: TabProps & { issued?: string }) {
	const client = useQueryClient();
	const rotate = useMutation({
		mutationFn: () =>
			api<{ secret: string }>(`/applications/${app.clientId}/secret`, {
				method: "POST",
			}),
		onSuccess: () => invalidateApplications(client),
		onError: failed("重新生成 client secret 失败"),
	});
	const shown = rotate.data?.secret ?? issued;
	return (
		<div className="max-w-2xl">
			<PropRow
				label="client secret"
				hint="后端换取令牌时使用，仅在生成时显示一次。"
				actions={
					!shown &&
					editable && (
						<ConfirmDialog
							trigger={
								<Button
									type="button"
									variant="ghost"
									size="sm"
									disabled={rotate.isPending}
								>
									重新生成
								</Button>
							}
							title="重新生成 client secret？"
							action="重新生成"
							destructive={false}
							onConfirm={() => rotate.mutate()}
						>
							旧的 client secret 将立即失效，仍在使用它的后端将无法换取令牌。
						</ConfirmDialog>
					)
				}
			>
				{shown ? (
					<Alert variant="warning">
						<AlertDescription>
							新的 client secret 仅显示一次：
							<span className="block break-all font-mono">{shown}</span>
						</AlertDescription>
					</Alert>
				) : (
					<span className="break-all font-mono text-muted-foreground text-sm">
						••••••••••••••••
					</span>
				)}
			</PropRow>
		</div>
	);
}
