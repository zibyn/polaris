import type { ReactNode } from "react";

// Muted is secondary text: a value not there yet, or what a row does.
export function Muted({ children }: { children: ReactNode }) {
	return <span className="text-muted-foreground">{children}</span>;
}
