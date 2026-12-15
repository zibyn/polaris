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
import {
	Empty,
	EmptyDescription,
	EmptyHeader,
	EmptyTitle,
} from "#/components/ui/empty";
import { api } from "#/lib/console-api";
import { invalidateUser, userSessionsQuery } from "#/lib/queries";

// Sessions is the 会话 section; 全部下线 sits in its title row.
export function Sessions({
	sub,
	writable,
}: {
	sub: string;
	writable: boolean;
}) {
	const client = useQueryClient();
	const list = useSuspenseQuery(userSessionsQuery(sub)).data.sessions;
	const end = useMutation({
		mutationFn: (id: string) =>
			api(
				`/users/${encodeURIComponent(sub)}/sessions/${encodeURIComponent(id)}`,
				{ method: "DELETE" },
			),
		onSuccess: () => invalidateUser(client, sub),
		onError: failed("下线会话失败"),
	});
	const active = list.filter((s) => s.active);
	// For a lost device: sign the User out everywhere in one go, rather than
	// row by row.
	const endAll = useMutation({
		mutationFn: () =>
			Promise.all(
				active.map((s) =>
					api(
						`/users/${encodeURIComponent(sub)}/sessions/${encodeURIComponent(s.id)}`,
						{ method: "DELETE" },
					),
				),
			),
		onSettled: () => invalidateUser(client, sub),
		onSuccess: () => toast.success("已全部下线"),
		onError: failed("下线会话失败"),
	});
	return (
		<Section
			title="会话"
			actions={
				writable &&
				active.length > 1 && (
					<ConfirmDialog
						trigger={
							<Button size="sm" variant="outline" disabled={endAll.isPending}>
								全部下线
							</Button>
						}
						title="下线该用户的全部会话？"
						action="全部下线"
						onConfirm={() => endAll.mutate()}
					>
						用户将在所有设备上退出登录。
					</ConfirmDialog>
				)
			}
		>
			<SessionList
				sessions={list}
				onEnd={writable ? (id) => end.mutate(id) : undefined}
				ending={end.isPending}
			/>
			{active.length === 0 && (
				<Empty className={list.length > 0 ? "mt-3 border" : "border"}>
					<EmptyHeader>
						<EmptyTitle>没有登录中的设备</EmptyTitle>
						<EmptyDescription>该用户当前未在任何设备上登录。</EmptyDescription>
					</EmptyHeader>
				</Empty>
			)}
		</Section>
	);
}
