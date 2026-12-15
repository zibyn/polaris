import type { Application } from "#/lib/api-types";

export const tabKeys = [
	"basic",
	"credentials",
	"login",
	"roles",
	"methods",
	"brand",
	"native",
	"webhook",
] as const;
export type TabKey = (typeof tabKeys)[number];
const tabLabels: Record<TabKey, string> = {
	basic: "基本",
	credentials: "凭据",
	login: "登录",
	roles: "角色",
	methods: "登录方式",
	brand: "品牌",
	native: "原生 App",
	webhook: "通知",
};
// tabsFor gives an Application's tabs in order, one save each, like the
// settings categories. An M2M Application has no login to configure but
// carries Roles; the built-in ones always follow the instance's login
// methods and brand.
const tabShown: Record<TabKey, (app: Application) => boolean> = {
	basic: () => true,
	credentials: (app) => app.type !== "public",
	login: (app) => app.type !== "m2m",
	roles: (app) => app.type === "m2m",
	methods: (app) => app.type !== "m2m" && !app.builtin,
	brand: (app) => app.type !== "m2m" && !app.builtin,
	native: (app) => app.type === "public",
	webhook: () => true,
};
export const tabsFor = (app: Application) =>
	tabKeys
		.filter((key) => tabShown[key](app))
		.map((key) => [key, tabLabels[key]] as const);

export type TabProps = { app: Application; editable: boolean };
