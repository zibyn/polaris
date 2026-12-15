import { failed } from "#/components/form";
import { ItemList, PropRow } from "#/components/item-list";
import { Section } from "#/components/section";
import { Button } from "#/components/ui/button";
import { api } from "#/lib/account-api";
import { saveFile } from "#/lib/download";
import type { Guard } from "./guard";
import { Muted } from "./muted";

async function exportData(sub: string) {
	const data = await api<unknown>("/export");
	saveFile(
		`polaris-${sub}.json`,
		new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
	);
}

export function DataPrivacy({ sub, guard }: { sub: string; guard: Guard }) {
	return (
		<Section title="数据与隐私" id="privacy">
			<ItemList>
				<PropRow
					label="导出我的数据"
					actions={
						<Button
							variant="ghost"
							size="sm"
							onClick={() =>
								guard(() => exportData(sub).catch(failed("导出失败")))
							}
						>
							导出
						</Button>
					}
				>
					<Muted>登录方式、设备与会话、同意记录和安全事件，JSON 格式</Muted>
				</PropRow>
			</ItemList>
		</Section>
	);
}
