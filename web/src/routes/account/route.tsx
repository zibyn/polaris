import { createFileRoute } from "@tanstack/react-router";
import { FullPage, RouteError, RoutePending } from "#/components/route-states";
import { accountMeQuery } from "#/lib/account-queries";

// The account center's pages render once the signed-in User is known;
// without a token api leaves for the login page and never returns.
export const Route = createFileRoute("/account")({
	beforeLoad: async ({ context }) => ({
		me: await context.queryClient.ensureQueryData(accountMeQuery),
	}),
	pendingComponent: () => (
		<FullPage>
			<RoutePending />
		</FullPage>
	),
	errorComponent: (props) => (
		<FullPage>
			<RouteError {...props} />
		</FullPage>
	),
});
