import {
	useIsMutating,
	useMutation,
	useQueryClient,
} from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { failed } from "#/components/form";
import { api } from "#/lib/console-api";
import { invalidateUser } from "#/lib/queries";

// useUserAction calls a users:write operation on sub (path under
// /users/{sub}) and refreshes what it changes; what names it in the toast
// if it fails; leave goes back to the Users list after it. The header and the page each hold one; both see whether a
// call is running.
export function useUserAction(sub: string) {
	const client = useQueryClient();
	const navigate = useNavigate();
	const mutationKey = ["user-action", sub];
	const { mutate } = useMutation({
		mutationKey,
		mutationFn: (a: {
			method: "POST" | "PUT" | "DELETE";
			path: string;
			body?: unknown;
			what: string;
			leave?: boolean;
		}) =>
			api(`/users/${encodeURIComponent(sub)}${a.path}`, {
				method: a.method,
				body: a.body,
			}),
		onSuccess: (_, a) => {
			if (a.leave) {
				navigate({ to: "/console/users" });
			}
			return invalidateUser(client, sub);
		},
		onError: (e, a) => failed(a.what)(e),
	});
	const isPending = useIsMutating({ mutationKey }) > 0;
	return { mutate, isPending };
}

export type UserAction = ReturnType<typeof useUserAction>;
