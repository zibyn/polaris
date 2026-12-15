import { useQueryClient } from "@tanstack/react-query";
import { BrandSection } from "#/components/brand-section";
import {
	invalidatePolicy,
	patchPolicyBrandLogo,
	useSavePolicy,
} from "#/lib/queries";
import { usePolicy } from "./policy";

// BrandTab is the instance's 品牌: every Application's login pages show it
// unless they override an item (ADR 0028).
export function BrandTab() {
	const { policy, editable } = usePolicy();
	const save = useSavePolicy();
	const client = useQueryClient();
	return (
		<BrandSection
			intro="设置任一项后，登录页上方改为这里的 Logo 和品牌名，底部不再显示「由 Polaris 提供安全登录」。应用可在品牌标签中逐项覆盖。"
			brand={policy.brand}
			editable={editable}
			follows="Polaris"
			followsColor="#171717"
			logoPath="/settings/brand/logo"
			onLogo={(logo) => {
				// The next save sends the Logo back; it must be this one.
				patchPolicyBrandLogo(client, logo);
				return invalidatePolicy(client);
			}}
			save={{
				...save,
				mutate: (brand, o) => save.mutate({ brand }, o),
			}}
		/>
	);
}
