import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "#/lib/console-api";
import { invalidateRoles } from "#/lib/queries";

// useSetRoles replaces the User's Roles on one API resource.
export function useSetRoles(sub: string) {
	const client = useQueryClient();
	return useMutation({
		mutationFn: (v: { api: string; roles: string[] }) =>
			api(`/users/${encodeURIComponent(sub)}/roles`, {
				method: "PUT",
				body: v,
			}),
		onSuccess: () => invalidateRoles(client, sub),
	});
}
