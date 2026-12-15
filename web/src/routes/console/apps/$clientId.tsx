import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import {
	createFileRoute,
	Link,
	notFound,
	stripSearchParams,
	useNavigate,
	useParams,
	useSearch,
} from "@tanstack/react-router";
import { type ReactNode, useEffect, useState } from "react";
import { z } from "zod";
import { IdLine } from "#/components/section";
import { Alert, AlertDescription } from "#/components/ui/alert";
import { Badge } from "#/components/ui/badge";
import { TabsContent } from "#/components/ui/tabs";
import { typeName } from "#/lib/apps";
import { platformKeys } from "#/lib/onboarding";
import {
	apisQuery,
	applicationRolesQuery,
	applicationsQuery,
} from "#/lib/queries";
import { tabSearch } from "#/lib/tabs";
import { type Header, useCan } from "#/routes/console/route";
import { AppBrand } from "./-components/app-brand";
import { BasicTab } from "./-components/basic-tab";
import { ClientAuthn } from "./-components/client-authn";
import { Guide } from "./-components/guide";
import { LoginMethods } from "./-components/login-methods";
import { LoginTab } from "./-components/login-tab";
import { NativeApps } from "./-components/native-apps";
import { NotifyTab } from "./-components/notify-tab";
import { Onboarding } from "./-components/onboarding";
import { RolesTab } from "./-components/roles-tab";
import { tabKeys, tabsFor } from "./-components/tabs";

const defaults = { tab: tabKeys[0] } as const;
const search = tabSearch(tabKeys).extend({
	// set once, by the create page: show the 接入清单 for this platform
	onboarding: z.enum(platformKeys).optional().catch(undefined),
});

export const Route = createFileRoute("/console/apps/$clientId")({
	staticData: { crumb: ApplicationName, useHeader },
	validateSearch: search,
	search: { middlewares: [stripSearchParams(defaults)] },
	loader: async ({ context: { queryClient }, params }) => {
		const [apps] = await Promise.all([
			queryClient.ensureQueryData(applicationsQuery),
			queryClient.ensureQueryData(apisQuery),
		]);
		const app = apps.applications.find((a) => a.clientId === params.clientId);
		if (!app) {
			throw notFound();
		}
		// Only an M2M Application has a 角色 Tab.
		if (app.type === "m2m") {
			await queryClient.ensureQueryData(applicationRolesQuery(params.clientId));
		}
	},
	notFoundComponent: () => (
		<p className="text-sm">
			应用不存在或已被删除。
			<Link to="/console/apps" className="underline">
				返回应用列表
			</Link>
		</p>
	),
	component: ApplicationPage,
});

const useApplication = (clientId: string) =>
	useQuery(applicationsQuery).data?.applications.find(
		(a) => a.clientId === clientId,
	);

// ApplicationName is the Application's crumb, kept current by the query.
function ApplicationName(): ReactNode {
	const { clientId } = useParams({ from: "/console/apps/$clientId" });
	return useApplication(clientId)?.name;
}

// useHeader heads an Application's page: its name, type and tabs, why it
// can't be edited, and the 接入清单 right after creating it.
function useHeader(): Header | null {
	const { clientId } = useParams({ from: "/console/apps/$clientId" });
	const search = useSearch({ from: "/console/apps/$clientId" });
	// The 接入清单 shows once: kept for this visit, gone from the URL so a
	// reload or a copied link doesn't bring it back.
	const [onboarding] = useState(search.onboarding);
	const navigate = useNavigate({ from: "/console/apps/$clientId" });
	useEffect(() => {
		if (search.onboarding) {
			navigate({
				search: (s) => ({ ...s, onboarding: undefined }),
				replace: true,
			});
		}
	}, [search.onboarding, navigate]);
	const app = useApplication(clientId);
	const can = useCan();
	if (!app) {
		return null;
	}
	const editable = can("applications:write") && !app.builtin;
	return {
		title: app.name,
		badges: (
			<>
				<Badge variant="secondary">{typeName[app.type]}</Badge>
				{app.builtin && <Badge variant="outline">内置</Badge>}
			</>
		),
		ids: <IdLine label="client_id" value={app.clientId} />,
		tabs: tabsFor(app),
		details: (
			<>
				{!editable && (
					<p className="text-muted-foreground text-sm">
						{app.builtin
							? "内置应用不能修改或删除。"
							: "需要「管理员」角色才能修改。"}
					</p>
				)}
				{app.noLoginMethod && (
					<Alert variant="warning">
						<AlertDescription>
							该应用指定的登录方式在实例中均未开启，用户无法登录。
							<Link
								to="/console/apps/$clientId"
								params={{ clientId }}
								search={{ tab: "methods" }}
							>
								修改登录方式
							</Link>
						</AlertDescription>
					</Alert>
				)}
				{onboarding && <Onboarding app={app} platform={onboarding} />}
			</>
		),
	};
}

function ApplicationPage() {
	const { clientId } = Route.useParams();
	const { applications } = useSuspenseQuery(applicationsQuery).data;
	const can = useCan();
	const app = applications.find((a) => a.clientId === clientId);
	// The loader checked; this covers it going in a later refetch.
	if (!app) {
		throw notFound();
	}
	const editable = can("applications:write") && !app.builtin;
	const shown = new Set<string>(tabsFor(app).map(([key]) => key));
	return (
		<div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_22rem]">
			<div className="min-w-0">
				<TabsContent value="basic">
					<BasicTab app={app} editable={editable} />
				</TabsContent>
				{shown.has("credentials") && (
					<TabsContent value="credentials">
						<ClientAuthn app={app} editable={editable} />
					</TabsContent>
				)}
				{shown.has("login") && (
					<TabsContent value="login">
						<LoginTab app={app} editable={editable} />
					</TabsContent>
				)}
				{shown.has("roles") && (
					<TabsContent value="roles">
						<RolesTab app={app} />
					</TabsContent>
				)}
				{shown.has("methods") && (
					<TabsContent value="methods">
						<LoginMethods app={app} editable={editable} />
					</TabsContent>
				)}
				{shown.has("brand") && (
					<TabsContent value="brand">
						<AppBrand app={app} editable={editable} />
					</TabsContent>
				)}
				{shown.has("native") && (
					<TabsContent value="native">
						<NativeApps app={app} editable={editable} />
					</TabsContent>
				)}
				<TabsContent value="webhook">
					<NotifyTab app={app} editable={editable} />
				</TabsContent>
			</div>
			{!app.builtin && <Guide app={app} />}
		</div>
	);
}
