import { Link, useBlocker } from "@tanstack/react-router";
import { Check, ChevronRight } from "lucide-react";
import { useEffect, useState } from "react";
import { ConfirmDialog } from "#/components/confirm-dialog";
import { CopyButton } from "#/components/copy-button";
import { Checkbox } from "#/components/ui/checkbox";
import {
	Collapsible,
	CollapsibleContent,
	CollapsibleTrigger,
} from "#/components/ui/collapsible";
import { Label } from "#/components/ui/label";
import type { Application } from "#/lib/api-types";
import {
	checklist,
	newSecrets,
	type Platform,
	snippet,
} from "#/lib/onboarding";

const steps = {
	clientId: "记下 client_id",
	secret: "保存 client secret",
	api: "选择默认 API 资源（可选）",
	code: "接入代码",
};

// Onboarding is the 接入清单 shown once, right after the create page sent
// us here; each step ticks itself from the Application. A new client
// secret holds the reader on this page until they say it's saved.
export function Onboarding({
	app,
	platform,
}: {
	app: Application;
	platform: Platform;
}) {
	const [secret] = useState(() => newSecrets.get(app.clientId));
	useEffect(() => {
		newSecrets.delete(app.clientId);
	}, [app.clientId]);
	const [saved, setSaved] = useState(false);
	const holding = !!secret && !saved;
	const blocker = useBlocker({
		shouldBlockFn: ({ current, next }) =>
			holding && current.pathname !== next.pathname,
		enableBeforeUnload: () => holding,
		withResolver: true,
	});
	const issuer = location.origin;
	const code = snippet(platform, {
		issuer,
		clientId: app.clientId,
		redirectUri: app.redirectUris[0],
	});
	// After a reload the secret is gone: nothing left to save here.
	const items = checklist(app, saved || !secret);
	const body = {
		clientId: (
			<div className="flex items-center gap-2">
				<span className="font-mono text-sm">{app.clientId}</span>
				<CopyButton value={app.clientId} />
			</div>
		),
		secret: secret ? (
			<div className="space-y-2 rounded-xl bg-amber-500/10 p-4">
				<div className="flex items-center gap-2">
					<span className="break-all font-mono text-sm">{secret}</span>
					<CopyButton value={secret} />
				</div>
				<p className="text-[13px] text-muted-foreground">
					仅显示一次，请立即保存。丢失后需重新生成，旧的将立即失效。
				</p>
				<Label className="font-normal">
					<Checkbox checked={saved} onCheckedChange={setSaved} />
					我已保存 client secret
				</Label>
			</div>
		) : (
			<p className="text-[13px] text-muted-foreground">
				client secret 仅在创建时显示一次。如未保存，可在「凭据」标签中重新生成。
			</p>
		),
		api: (
			<p className="text-[13px] text-muted-foreground">
				{app.type === "m2m"
					? "access token 仅对该 API 有效，创建后不能更改。"
					: "用户的 access token 可调用该 API 资源，并包含用户在其中的角色。可在「基本」标签中选择，不调用自有 API 可跳过。"}
			</p>
		),
		code: (
			<div className="space-y-2">
				<p className="text-[13px] text-muted-foreground">{code.help}</p>
				<pre className="overflow-x-auto rounded-lg bg-card p-4 text-xs">
					{code.code}
				</pre>
				<div className="flex items-center gap-2 text-sm">
					<span className="text-muted-foreground">认证服务地址</span>
					<span className="font-mono">{issuer}</span>
					<CopyButton value={issuer} />
				</div>
			</div>
		),
	};
	return (
		<Collapsible
			defaultOpen
			className="rounded-xl bg-card p-6 ring-1 ring-foreground/10"
		>
			<CollapsibleTrigger className="flex items-center gap-1 font-semibold text-[15px] [&[data-panel-open]>svg]:rotate-90">
				<ChevronRight className="size-4 transition-transform" />
				接入清单
			</CollapsibleTrigger>
			<CollapsibleContent>
				<ol className="mt-4 space-y-4">
					{items.map((item, n) => (
						<li key={item.key} className="flex gap-3">
							<span
								className={`grid size-5 shrink-0 place-items-center rounded-full text-xs ${item.done ? "bg-primary text-primary-foreground" : "bg-card text-primary-ink ring-1 ring-border"}`}
							>
								{item.done ? <Check className="size-3" /> : n + 1}
							</span>
							<div className="flex-1 space-y-1">
								<p className="font-medium text-sm">
									{item.key === "api" && app.type === "m2m"
										? "默认 API 资源"
										: steps[item.key]}
								</p>
								{body[item.key]}
							</div>
						</li>
					))}
				</ol>
				<div className="mt-4 space-y-1 text-muted-foreground text-sm">
					<p>
						在
						<Link to="/console/sign-in" className="underline">
							「登录方式」
						</Link>
						中查看用户可用的登录方式。
					</p>
					<p>
						如需在用户注销时清理数据，请配置
						<Link
							to="/console/apps/$clientId"
							params={{ clientId: app.clientId }}
							search={{ tab: "webhook" }}
							className="underline"
						>
							「通知」
						</Link>
						。
					</p>
				</div>
			</CollapsibleContent>
			<ConfirmDialog
				open={blocker.status === "blocked"}
				onOpenChange={(open) => !open && blocker.reset?.()}
				title="离开前保存 client secret？"
			>
				client secret
				仅显示一次，离开后无法再查看。请先保存，并勾选「我已保存」。
			</ConfirmDialog>
		</Collapsible>
	);
}
