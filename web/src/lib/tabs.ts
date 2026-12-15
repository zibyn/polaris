// ?tab= validation derived from the same key list the page's TabsTriggers
// are drawn from; the first key is the default and stays out of the URL.
import { z } from "zod";

export const tabSearch = <const K extends readonly [string, ...string[]]>(
	keys: K,
) =>
	z.object({
		tab: z.enum(keys).default(keys[0]).catch(keys[0]),
	});
