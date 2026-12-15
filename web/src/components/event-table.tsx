import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Cog } from "lucide-react";
import type { ReactNode } from "react";
import { ItemList } from "#/components/item-list";
import { Avatar, AvatarFallback } from "#/components/ui/avatar";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemMedia,
} from "#/components/ui/item";
import {
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
} from "#/components/ui/table";
import { UserAvatar } from "#/components/user-avatar";
import type { AuditEvent } from "#/lib/api-types";
import { actor, describe, doneBy, type Part } from "#/lib/audit";
import { formatDate } from "#/lib/format";
import { apisQuery, applicationsQuery } from "#/lib/queries";
import { useCan } from "#/routes/console/route";

function Sentence({ parts }: { parts: Part[] }) {
	return parts.map((p, i) => {
		const key = `${i}`;
		if (typeof p === "string") {
			return p;
		}
		const className = p.mono ? "font-mono text-xs" : undefined;
		if (p.user) {
			return (
				<Link
					key={key}
					to="/console/users/$sub"
					params={{ sub: p.user }}
					className="underline-offset-2 hover:underline"
				>
					{p.text}
				</Link>
			);
		}
		if (p.app) {
			return (
				<Link
					key={key}
					to="/console/apps/$clientId"
					params={{ clientId: p.app }}
					className="underline-offset-2 hover:underline"
				>
					{p.text}
				</Link>
			);
		}
		return (
			<span key={key} className={className}>
				{p.text}
			</span>
		);
	});
}

// useNames fetches the Application and API resource names events refer
// to; naming is true until they're in.
function useNames() {
	const can = useCan();
	const readApps = can("applications:read");
	const apps = useQuery({ ...applicationsQuery, enabled: readApps });
	const apis = useQuery({ ...apisQuery, enabled: readApps });
	return {
		names: {
			apps: readApps ? apps.data?.applications : undefined,
			apis: apis.data?.apis,
		},
		// Wait for the names, or every ID would show raw as if deleted.
		naming: readApps && (apps.isPending || apis.isPending),
	};
}

// EventTable is the audit log as 时间 / 操作人 / 事件描述, shared by the
// audit page and the overview. empty is what a row says when there are
// no events.
export function EventTable({
	events,
	empty,
}: {
	events: AuditEvent[];
	empty?: ReactNode;
}) {
	const { names, naming } = useNames();
	return (
		<Table>
			<TableHeader>
				<TableRow>
					<TableHead className="w-24 sm:w-44">时间</TableHead>
					<TableHead className="w-20 sm:w-40">操作人</TableHead>
					<TableHead>事件描述</TableHead>
				</TableRow>
			</TableHeader>
			<TableBody>
				{(naming ? [] : events).map((ev) => {
					const { parts, title } = describe(ev, names);
					return (
						<TableRow key={ev.id}>
							<TableCell className="whitespace-normal text-muted-foreground text-xs tabular-nums sm:whitespace-nowrap">
								{formatDate(ev.at)}
							</TableCell>
							<TableCell className="max-w-40 truncate">
								<Sentence parts={actor(ev, names)} />
							</TableCell>
							<TableCell className="whitespace-normal" title={title}>
								<Sentence parts={parts} />
							</TableCell>
						</TableRow>
					);
				})}
				{empty && !naming && events.length === 0 && (
					<TableRow>
						<TableCell
							colSpan={3}
							className="text-center text-muted-foreground"
						>
							<span className="inline-flex items-center gap-2">{empty}</span>
						</TableCell>
					</TableRow>
				)}
			</TableBody>
		</Table>
	);
}

// EventList is the overview's recent events: one line each, who did it
// and what, then when. The system has no name to show: its icon stands
// in, and the sentence names its own subject (用户 a 用密码登录了 …).
export function EventList({ events }: { events: AuditEvent[] }) {
	const { names, naming } = useNames();
	return (
		<ItemList>
			{(naming ? [] : events).map((ev) => {
				const { parts, title } = describe(ev, names);
				const who = actor(ev, names);
				const [first] = who;
				const system = !doneBy(ev);
				return (
					<Item key={ev.id} size="sm" className="py-2">
						<ItemMedia>
							{system ? (
								<Avatar size="sm">
									<AvatarFallback className="bg-canvas text-faint">
										<Cog className="size-3.5" />
									</AvatarFallback>
								</Avatar>
							) : (
								<UserAvatar
									name={
										doneBy(ev) === ev.sub
											? ev.user // 用户本人
											: typeof first === "string"
												? undefined
												: first.text
									}
								/>
							)}
						</ItemMedia>
						<ItemContent className="min-w-0">
							<p title={title}>
								{system ? (
									<span className="sr-only">系统：</span>
								) : (
									<>
										<span className="font-medium">
											<Sentence parts={who} />
										</span>{" "}
									</>
								)}
								<Sentence parts={parts} />
							</p>
						</ItemContent>
						<ItemActions className="text-faint text-xs tabular-nums">
							{formatDate(ev.at)}
						</ItemActions>
					</Item>
				);
			})}
		</ItemList>
	);
}
