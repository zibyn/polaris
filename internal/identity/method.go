package identity

import "strings"

// Login methods (登录方式), in the terms of applications.login_methods and
// sessions.login_method (ADR 0027); a Provider is ProviderMethod(id).
const (
	MethodSMS      = "sms"
	MethodEmail    = "email"
	MethodPassword = "password"
	MethodPasskey  = "passkey"
)

const providerPrefix = "provider:"

// ProviderMethod is the login method of the Provider id.
func ProviderMethod(id string) string { return providerPrefix + id }

// MethodProvider is the Provider id of method, if it is a Provider's.
func MethodProvider(method string) (id string, ok bool) {
	return strings.CutPrefix(method, providerPrefix)
}

// CodeKind is one row of the one table mapping an Identifier kind a login
// code can go to onto its login method, its 两步验证 code factor, its Channel
// kind and the amr (RFC 8176) a code to it proves.
type CodeKind struct {
	Kind    string // Identifier kind: phone, email
	Method  string // login method (ADR 0027)
	Factor  string // 两步验证 code factor name (twofactor.Factor)
	Channel string // Channel kind, as metrics name it
	AMR     string // amr a code to it proves
}

// codeKinds is that table: adding or renaming a code kind changes it here.
var codeKinds = []CodeKind{
	{Kind: "phone", Method: MethodSMS, Factor: "sms", Channel: "sms", AMR: "sms"},
	{Kind: "email", Method: MethodEmail, Factor: "email", Channel: "email", AMR: "otp"},
}

// CodeKindOf returns the table's row for an Identifier kind.
func CodeKindOf(kind string) (CodeKind, bool) {
	for _, c := range codeKinds {
		if c.Kind == kind {
			return c, true
		}
	}
	return CodeKind{}, false
}

// CodeKindOfFactor returns the table's row for a code factor name.
func CodeKindOfFactor(factor string) (CodeKind, bool) {
	for _, c := range codeKinds {
		if c.Factor == factor {
			return c, true
		}
	}
	return CodeKind{}, false
}

// CodeMethod is the login method a code to an Identifier of kind is; "" for
// a kind no code goes to.
func CodeMethod(kind string) string {
	c, _ := CodeKindOf(kind)
	return c.Method
}
