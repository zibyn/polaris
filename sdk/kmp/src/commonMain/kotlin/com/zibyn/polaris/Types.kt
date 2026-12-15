package com.zibyn.polaris

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

public class PolarisConfig(
  /** Polaris's address, e.g. `https://auth.example.com`. */
  public val issuer: String,
  /** The App's Application (public) in Polaris. */
  public val clientId: String,
  public val scope: String = "openid offline_access",
) {
  public companion object {
    /**
     * The built-in Application the account center signs in as. Tokens issued
     * to it are for the Account API, which is what adding a Passkey needs;
     * [Polaris.signInForAccountWithPasskey] and friends sign in to it.
     */
    public const val ACCOUNT_CLIENT_ID: String = "polaris-account"
  }
}

/** The tokens of a signed-in User; [expiresAt] is the access token's expiry in Unix seconds. */
@Serializable
public data class Tokens(
  val accessToken: String,
  val refreshToken: String? = null,
  val idToken: String? = null,
  val expiresAt: Long,
)

/** What the terms checkbox links to, and the version to sign in with once it is ticked. */
@Serializable
public data class Terms(
  @SerialName("terms_url") val termsUrl: String,
  @SerialName("privacy_url") val privacyUrl: String,
  val version: String,
)

/** A Passkey on the User's account, from the account center. */
@Serializable
public data class Passkey(
  val id: String,
  /** How the User knows it: the provider's name until they rename it. */
  val name: String,
  val createdAt: String,
  /** Null until it has signed in once. */
  val lastUsedAt: String? = null,
)

/** A sign-in in progress; pass it to the next step. */
public class AuthSession internal constructor(
  internal val id: String,
  internal val verifier: String,
  internal val termsVersion: String,
  // Signing in to the account center rather than the App: a different
  // Application, whose tokens go to the Account API.
  internal val account: Boolean = false,
)

/** A code went out: ask the User for it and call [Polaris.verifyCode]. */
public class CodeSent(public val session: AuthSession)

public sealed interface SignInStep {
  public data object SignedIn : SignInStep
  /** The instance wants a phone number the User has not bound: [Polaris.sendCode] to one with this session. */
  public class PhoneRequired(public val session: AuthSession) : SignInStep
  /** The account is 待激活: set the User's own password with [Polaris.setPassword], or delete it with [Polaris.deletePendingAccount]. */
  public class PasswordRequired(public val session: AuthSession) : SignInStep
  /** The User has 两步验证 on: ask for a code from their authenticator ([Polaris.verifyTotp]) or a 恢复码 ([Polaris.verifyRecoveryCode]). */
  public class TotpRequired(public val session: AuthSession) : SignInStep
  /** The User does 两步验证 with a Passkey: [Polaris.verifyPasskey], or a 恢复码 ([Polaris.verifyRecoveryCode]). */
  public class PasskeyRequired(public val session: AuthSession) : SignInStep
  /**
   * The User does 两步验证 with a code to the phone number ([TwoFactorMethod.SMS]) or email
   * ([TwoFactorMethod.EMAIL]) they added. Nothing is sent yet: [Polaris.sendTwoFactorCode],
   * then [Polaris.verifyCode]; or a 恢复码 ([Polaris.verifyRecoveryCode]).
   */
  public class TwoFactorCodeRequired(public val session: AuthSession, public val method: TwoFactorMethod) : SignInStep
  /**
   * The User has more than one way to do 两步验证: let them pick among [methods], in the
   * server's order, then go on as for that one's step; [Polaris.verifyRecoveryCode] works too.
   */
  public class TwoFactorChoice(public val session: AuthSession, public val methods: List<TwoFactorMethod>) : SignInStep
}

/** A way to do 两步验证, as the direct auth API names it. */
public enum class TwoFactorMethod(internal val wire: String) {
  /** [Polaris.verifyTotp]. */
  TOTP("totp"),
  /** [Polaris.verifyPasskey]. */
  PASSKEY("passkey"),
  /** [Polaris.sendTwoFactorCode], then [Polaris.verifyCode]. */
  SMS("sms"),
  /** [Polaris.sendTwoFactorCode], then [Polaris.verifyCode]. */
  EMAIL("email"),
}

/**
 * An error from Polaris or the SDK. [error] is the OAuth error code, or
 * one of the constants below; for `invalid_request` [description] says what
 * the User got wrong in words fit to show.
 */
public class PolarisException(public val error: String, public val description: String? = null) :
  Exception(if (description == null) error else "$error: $description") {
  public companion object {
    /** No User is signed in, or their Session ended (signed out elsewhere, refresh token reused, deleted). Sign in again. */
    public const val SIGNED_OUT: String = "signed_out"
    /** Deleting the account needs a sign-in in the last 10 minutes: sign in again, then retry. */
    public const val REAUTHENTICATE: String = "insufficient_user_authentication"
    /** The server asked for a sign-in step this SDK version does not know: ask the User to update the App. */
    public const val UNSUPPORTED_STEP: String = "unsupported_step"
    /** The User dismissed the system Passkey sheet. Not a failure: leave the sign-in as it was. */
    public const val PASSKEY_CANCELLED: String = "passkey_cancelled"
    /** This device cannot do Passkeys (an Android phone without Google Play services), or the App passed no [PasskeyPrompt]. */
    public const val PASSKEY_UNAVAILABLE: String = "passkey_unavailable"
  }
}
