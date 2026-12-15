import {
	useMutation,
	useQueryClient,
	useSuspenseQuery,
} from "@tanstack/react-query";
import { toast } from "sonner";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { failed } from "#/components/form";
import { Section } from "#/components/section";
import { SessionList } from "#/components/session-list";
import { Button } from "#/components/ui/button";
import { api } from "#/lib/account-api";
import {
	accountSessionsQuery,
	invalidateAccountSessions,
} from "#/lib/account-queries";

export function Sessions() {
	const queryClient = useQueryClient();
	const { sessions } = useSuspenseQuery(accountSessionsQuery).data;
	const end = useMutation({
		mutationFn: (id: string) => api(`/sessions/${id}`, { method: "DELETE" }),
		onSuccess: () => invalidateAccountSessions(queryClient),
		onError: failed("下线失败"),
	});
	// The one action for a lost device: this browser stays signed in.
	const others = sessions.filter((s) => s.active && !s.current);
	const endOthers = useMutation({
		mutationFn: () =>
			Promise.all(
				others.map((s) => api(`/sessions/${s.id}`, { method: "DELETE" })),
			),
		onSettled: () => invalidateAccountSessions(queryClient),
		onSuccess: () => toast.success("其他设备已下线"),
		onError: failed("下线失败"),
	});
	return (
		<Section
			title="设备与会话"
			id="sessions"
			intro="登录过的设备和会话，已结束的保留 30 天"
			actions={
				others.length > 0 && (
					<ConfirmDialog
						trigger={
							<Button
								variant="outline"
								size="sm"
								disabled={endOthers.isPending}
							>
								下线其他设备
							</Button>
						}
						title="下线其他设备?"
						action="下线其他设备"
						onConfirm={() => endOthers.mutate()}
					>
						其他设备需重新登录，本设备不受影响。
					</ConfirmDialog>
				)
			}
		>
			<SessionList
				sessions={sessions}
				onEnd={(id) => end.mutate(id)}
				ending={end.isPending}
			/>
		</Section>
	);
}
