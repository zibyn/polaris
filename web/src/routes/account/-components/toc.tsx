import { useEffect, useState } from "react";
import { buttonVariants } from "#/components/ui/button";

// Toc is the page's table of contents: a column on wide screens that marks
// the section in view, a row of links on narrow ones.
const tocItems = [
	["profile", "个人资料"],
	["methods", "登录方式"],
	// The 安全 section keeps #passkeys, where passkey-endpoints points.
	["passkeys", "安全"],
	["sessions", "设备与会话"],
	["logins", "最近登录"],
	["privacy", "数据与隐私"],
] as const;

export function Toc() {
	const [current, setCurrent] = useState<string>("profile");
	useEffect(() => {
		const seen = new IntersectionObserver(
			(entries) => {
				const top = entries
					.filter((e) => e.isIntersecting)
					.sort(
						(a, b) => a.boundingClientRect.top - b.boundingClientRect.top,
					)[0];
				if (top) setCurrent(top.target.id);
			},
			{ rootMargin: "-56px 0px -60% 0px" },
		);
		for (const [id] of tocItems) {
			const el = document.getElementById(id);
			if (el) seen.observe(el);
		}
		return () => seen.disconnect();
	}, []);
	return (
		<nav
			aria-label="账号中心目录"
			className="-mx-4 flex gap-1 overflow-x-auto px-4 lg:sticky lg:top-20 lg:mx-0 lg:flex-col lg:px-0"
		>
			{tocItems.map(([id, label]) => (
				<a
					key={id}
					href={`#${id}`}
					aria-current={current === id ? "location" : undefined}
					className={buttonVariants({
						variant: current === id ? "secondary" : "ghost",
						size: "sm",
						className: "shrink-0 justify-start",
					})}
				>
					{label}
				</a>
			))}
		</nav>
	);
}
