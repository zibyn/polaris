import { useState } from "react";
import { ItemList, PropRow } from "#/components/item-list";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import type { Identifier, UserDetail } from "#/lib/api-types";
import { kindName } from "#/lib/labels";
import { identifierKinds } from "#/lib/users";
import { ChangeIdentifier } from "./change-identifier";

export function IdentifiersSection({
	user: u,
	writable,
}: {
	user: UserDetail;
	writable: boolean;
}) {
	const [changing, setChanging] = useState<Identifier["kind"] | null>(null);
	return (
		<>
			<Section title="登录标识与密码">
				<ItemList>
					{identifierKinds.map((kind) => {
						const value = u.identifiers.find((i) => i.kind === kind)?.value;
						return (
							<PropRow
								key={kind}
								label={kindName[kind]}
								actions={
									writable && (
										<Button
											size="sm"
											variant="ghost"
											onClick={() => setChanging(kind)}
										>
											{value ? "更换" : "绑定"}
										</Button>
									)
								}
							>
								{value ?? <span className="text-muted-foreground">未绑定</span>}
							</PropRow>
						);
					})}
					<PropRow label="密码">{u.hasPassword ? "已设置" : "未设置"}</PropRow>
				</ItemList>
			</Section>
			{changing && (
				<ChangeIdentifier
					sub={u.sub}
					kind={changing}
					current={u.identifiers.find((i) => i.kind === changing)?.value}
					onClose={() => setChanging(null)}
				/>
			)}
		</>
	);
}
