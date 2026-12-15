// SessionList is the 设备与会话/会话 list shared by the account center and
// the console: one row per session with its device, time and 下线 action.

import { ItemList } from "#/components/item-list";
import { Badge } from "#/components/ui/badge";
import { Button } from "#/components/ui/button";
import {
	Item,
	ItemActions,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import type { Session } from "#/lib/api-types";
import { deviceLabel } from "#/lib/device";
import { formatDate } from "#/lib/format";

export type SessionListItem = Pick<
	Session,
	| "id"
	| "userAgent"
	| "application"
	| "ip"
	| "authTime"
	| "lastSeenAt"
	| "active"
	| "endedAt"
> & {
	current?: boolean;
	expiresAt?: string;
};

export function SessionList({
	sessions,
	onEnd,
	ending = false,
}: {
	sessions: readonly SessionListItem[];
	onEnd?: (id: string) => void;
	ending?: boolean;
}) {
	return (
		<ItemList>
			{sessions.map((s) => {
				const ended = s.endedAt ?? s.expiresAt;
				const when = s.active
					? `最近活动 ${formatDate(s.lastSeenAt)}`
					: ended
						? `已结束 ${formatDate(ended)}`
						: `最近活动 ${formatDate(s.lastSeenAt)}`;
				return (
					<Item key={s.id} size="sm">
						<ItemContent className="min-w-0">
							<ItemTitle className="flex-wrap gap-y-1 font-normal">
								{deviceLabel(s.userAgent)} · {s.application}
								{s.current && <Badge>本设备</Badge>}
								{!s.active && <Badge variant="secondary">已结束</Badge>}
							</ItemTitle>
							<ItemDescription className="text-[13px]">
								{[s.ip, `登录于 ${formatDate(s.authTime)}`, when]
									.filter(Boolean)
									.join(" · ")}
							</ItemDescription>
						</ItemContent>
						{onEnd && s.active && !s.current && (
							<ItemActions>
								<Button
									variant="ghost"
									size="sm"
									disabled={ending}
									onClick={() => onEnd(s.id)}
								>
									下线
								</Button>
							</ItemActions>
						)}
					</Item>
				);
			})}
		</ItemList>
	);
}
