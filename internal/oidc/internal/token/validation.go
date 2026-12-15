package token

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zibyn/polaris/internal/oidc/goidc"
	"github.com/zibyn/polaris/internal/oidc/internal/hashutil"
	"github.com/zibyn/polaris/internal/oidc/internal/oidc"
)

type scopeValidationOptions struct {
	granted string
}

func validateScopes(ctx oidc.Context, req request, c *goidc.Client, opts *scopeValidationOptions) error {
	if req.scopes == "" {
		return nil
	}

	for s := range strings.FieldsSeq(req.scopes) {
		scope, ok := ctx.Scope(s)
		if !ok {
			return goidc.WrapError(goidc.ErrorCodeInvalidScope, "invalid scope", fmt.Errorf("scope %s does not match any available scope", s))
		}

		if !slices.Contains(strings.Fields(c.ScopeIDs), scope.ID) {
			return goidc.WrapError(goidc.ErrorCodeInvalidScope, "invalid scope", fmt.Errorf("scope %s is not allowed for the client", s))
		}

		if opts != nil && !slices.Contains(strings.Fields(opts.granted), s) {
			return goidc.WrapError(goidc.ErrorCodeInvalidScope, "invalid scope", fmt.Errorf("scope %s is not granted", s))
		}
	}

	return nil
}

func validatePKCE(ctx oidc.Context, req request, grant *goidc.Grant) error {
	if !ctx.PKCEEnabled {
		return nil
	}

	if grant.AuthParams.CodeChallenge == "" {
		// [RFC 9700] a token request containing a code_verifier parameter is
		// accepted only if a code_challenge parameter was present in the authorization request.
		if req.codeVerifier != "" {
			return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid code_verifier",
				errors.New("code_verifier was informed in the request, but no code_challenge was provided previously"))
		}
		return nil
	}

	// [RFC 7636] with a minimum length of 43 characters and a maximum length of 128 characters.
	if verifierLengh := len(req.codeVerifier); verifierLengh < 43 || verifierLengh > 128 {
		return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid code_verifier", fmt.Errorf("code_verifier length %d is outside the allowed range", verifierLengh))
	}

	method := ctx.PKCEDefaultChallengeMethod
	if grant.AuthParams.CodeChallengeMethod != "" && slices.Contains(ctx.PKCEChallengeMethods, grant.AuthParams.CodeChallengeMethod) {
		method = grant.AuthParams.CodeChallengeMethod
	}

	switch verifier, challenge := req.codeVerifier, grant.AuthParams.CodeChallenge; method {
	case goidc.CodeChallengeMethodPlain:
		if verifier != challenge {
			return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid code_verifier", errors.New("the code_verifier does not match the plain code_challenge"))
		}
	case goidc.CodeChallengeMethodSHA256:
		if hashutil.Thumbprint(verifier) != challenge {
			return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid code_verifier", errors.New("the code_verifier does not match the SHA-256 code_challenge"))
		}
	default:
		return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid code_verifier", fmt.Errorf("pkce method %s is not supported", method))
	}

	return nil
}
