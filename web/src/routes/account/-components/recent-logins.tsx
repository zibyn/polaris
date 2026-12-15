import { useSuspenseQuery } from "@tanstack/react-query";
import { ItemList } from "#/components/item-list";
import { Section } from "#/components/section";
import { Badge } from "#/components/ui/badge";
import {
	Item,
	ItemContent,
	ItemDescription,
	ItemTitle,
} from "#/components/ui/item";
import { accountLoginsQuery } from "#/lib/account-queries";
import { formatDate } from "#/lib/format";
import { loginLine } from "#/lib/logins";

// RecentLogins is the User's own login history: no actions per row, only a
// pointer to the password and to signing other devices out.
export function RecentLogins() {
	const { logins, failedCount } = useSuspenseQuery(accountLoginsQuery).data;
	return (
		<Section
			id="logins"
			title="最近登录"
			intro={
				failedCount > 0
					? `过去 30 天有 ${failedCount} 次登录失败`
					: "过去 30 天的登录，最多显示 50 条"
			}
		>
			{logins.length === 0 ? (
				<p className="text-muted-foreground">过去 30 天没有登录记录</p>
			) : (
				<ItemList>
					{logins.map((l, i) => {
						const line = loginLine(l);
						return (
							<Item
								// biome-ignore lint/suspicious/noArrayIndexKey: events carry no id; the list is never reordered
								key={i}
								size="sm"
							>
								<ItemContent className="min-w-0">
									<ItemTitle className="flex-wrap gap-y-1 font-normal">
										{line.what} · {l.application}
										<Badge
											variant={
												l.result === "succeeded" ? "secondary" : "destructive"
											}
										>
											{line.result}
										</Badge>
									</ItemTitle>
									<ItemDescription className="text-[13px]">
										{`${formatDate(l.at)} · ${line.device}`}
									</ItemDescription>
								</ItemContent>
							</Item>
						);
					})}
				</ItemList>
			)}
			<p className="mt-3 text-[13px] text-muted-foreground">
				发现异常登录？
				<a className="underline" href="#password">
					修改密码
				</a>
				,并在上方
				<a className="underline" href="#sessions">
					下线其他设备
				</a>
			</p>
		</Section>
	);
}
