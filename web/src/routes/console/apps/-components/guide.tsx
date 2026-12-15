import { Fragment } from "react";
import { CopyButton } from "#/components/copy-button";
import { buttonVariants } from "#/components/ui/button";
import {
	Card,
	CardAction,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "#/components/ui/card";
import type { Application } from "#/lib/api-types";
import { platformOf, platforms, snippet } from "#/lib/onboarding";

// Guide sits beside every tab: what to put in the code, and the code.
export function Guide({ app }: { app: Application }) {
	const issuer = location.origin;
	const platform = platformOf(app);
	const code = snippet(platform, {
		issuer,
		clientId: app.clientId,
		redirectUri: app.redirectUris[0],
	});
	const rows: [string, string | undefined][] = [
		["Issuer", issuer],
		["client_id", app.clientId],
		["回调地址", app.redirectUris[0]],
	];
	return (
		<Card className="xl:sticky xl:top-6">
			<CardHeader className="border-b">
				<CardTitle>接入指南</CardTitle>
				<CardDescription>{platforms[platform].name}</CardDescription>
				<CardAction>
					<a
						href="https://github.com/zibyn/polaris/tree/main/docs"
						target="_blank"
						rel="noreferrer"
						className={buttonVariants({ variant: "link", size: "sm" })}
					>
						完整文档
					</a>
				</CardAction>
			</CardHeader>
			<CardContent className="space-y-4">
				<dl className="grid grid-cols-[5rem_minmax(0,1fr)_auto] items-center gap-x-2 gap-y-1 text-sm">
					{rows
						.filter((r): r is [string, string] => !!r[1])
						.map(([k, v]) => (
							<Fragment key={k}>
								<dt className="text-muted-foreground">{k}</dt>
								<dd className="truncate font-mono text-xs" title={v}>
									{v}
								</dd>
								<CopyButton value={v} />
							</Fragment>
						))}
				</dl>
				<p className="text-muted-foreground text-sm">{code.help}</p>
				<pre className="overflow-x-auto rounded-lg bg-muted p-4 text-xs">
					{code.code}
				</pre>
			</CardContent>
		</Card>
	);
}
