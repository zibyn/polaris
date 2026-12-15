import { CopyButton } from "#/components/copy-button";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogTitle,
} from "#/components/ui/dialog";
import { recoveryCodesText } from "#/lib/account";
import { saveFile } from "#/lib/download";

// RecoveryCodes shows a new set of recovery codes, the only time they are
// shown.
export function RecoveryCodes({
	codes,
	onClose,
}: {
	codes: string[];
	onClose: () => void;
}) {
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent>
				<DialogTitle>保存恢复码</DialogTitle>
				<DialogDescription>
					无法使用验证器时，每个恢复码可代替一次 6
					位数字，用后失效。恢复码只显示一次，请妥善保存。
				</DialogDescription>
				<ul className="grid grid-cols-2 gap-2 rounded-lg bg-muted p-4 text-center font-mono">
					{codes.map((c) => (
						<li key={c}>{c}</li>
					))}
				</ul>
				<div className="flex justify-end gap-2">
					<CopyButton value={codes.join("\n")} />
					<Button
						variant="outline"
						size="sm"
						onClick={() =>
							saveFile(
								"polaris-recovery-codes.txt",
								new Blob([recoveryCodesText(location.hostname, codes)], {
									type: "text/plain",
								}),
							)
						}
					>
						下载
					</Button>
					<Button size="sm" onClick={onClose}>
						我已保存
					</Button>
				</div>
			</DialogContent>
		</Dialog>
	);
}
