import type { User } from "#/lib/api-types";
import { primaryIdentifier } from "#/lib/users";

// userName shows a User by their primary Identifier; one with none falls
// back to the first 8 characters of their ID.
export const userName = (u: User) =>
	primaryIdentifier(u.identifiers) ?? (
		<span className="font-mono text-muted-foreground">{u.sub.slice(0, 8)}</span>
	);
