import { api } from "#/lib/account-api";

// toProvider sends the browser to a Provider; it comes back to /account.
export const toProvider = (id: string, action: "bind" | "reauth") =>
	api<{ url: string }>(`/providers/${id}/${action}`, { method: "POST" }).then(
		(r) => location.assign(r.url),
	);
