import { useQueryClient } from "@tanstack/react-query";
import { BrandSection } from "#/components/brand-section";
import {
	invalidateApplications,
	patchApplication,
	useSaveApplication,
} from "#/lib/queries";
import type { TabProps } from "./tabs";

// AppBrand is the Application's own 品牌 items over the instance's (ADR
// 0028); the built-in Applications always follow, so they don't show it.
export function AppBrand({ app, editable }: TabProps) {
	const save = useSaveApplication(app);
	const client = useQueryClient();
	return (
		<BrandSection
			intro="默认跟随实例的品牌，填写的项覆盖实例设置。"
			brand={app.brand}
			editable={editable}
			follows="跟随实例"
			logoPath={`/applications/${app.clientId}/brand/logo`}
			onLogo={(logo) => {
				// The next save sends the Logo back; it must be this one.
				patchApplication(client, app.clientId, (a) => ({
					brand: { ...a.brand, logo },
				}));
				return invalidateApplications(client);
			}}
			save={{
				...save,
				mutate: (brand, o) => save.mutate({ brand }, o),
			}}
		/>
	);
}
