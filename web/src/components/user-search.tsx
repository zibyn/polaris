import { revalidateLogic, useForm } from "@tanstack/react-form";
import { Field, FieldError, FieldLabel } from "#/components/ui/field";
import { Input } from "#/components/ui/input";
import { searchSchema } from "#/lib/users";

// UserSearch is the user search box; it searches on Enter.
export function UserSearch({
	q,
	onSearch,
}: {
	q: string;
	onSearch: (q: string) => void;
}) {
	const form = useForm({
		defaultValues: { q },
		validationLogic: revalidateLogic(),
		validators: { onDynamic: searchSchema },
		onSubmit: ({ value }) => onSearch(value.q.trim()),
	});
	return (
		<form
			noValidate
			className="flex-1"
			onSubmit={(e) => {
				e.preventDefault();
				form.handleSubmit();
			}}
		>
			<form.Field name="q">
				{(field) => {
					const invalid = !field.state.meta.isValid;
					return (
						<Field data-invalid={invalid}>
							<FieldLabel htmlFor="user-search" className="sr-only">
								搜索用户
							</FieldLabel>
							<Input
								id="user-search"
								type="search"
								value={field.state.value}
								onBlur={field.handleBlur}
								onChange={(e) => field.handleChange(e.target.value)}
								aria-invalid={invalid}
								placeholder="搜索手机号、邮箱、用户名或用户 ID"
							/>
							{invalid && <FieldError errors={field.state.meta.errors} />}
						</Field>
					);
				}}
			</form.Field>
		</form>
	);
}
