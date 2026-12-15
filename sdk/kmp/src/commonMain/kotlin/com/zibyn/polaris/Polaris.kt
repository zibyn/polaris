package com.zibyn.polaris

import io.ktor.client.HttpClient

/**
 * Signs a User in through the direct auth API and holds their tokens.
 * Behaviour (single-flight refresh, reuse, sign-out): docs/sdk-behavior.md.
 */
public class Polaris(
  config: PolarisConfig,
  store: TokenStore,
  http: HttpClient = HttpClient(),
  // The system's Passkey sheet; without it Passkey sign-in and adding both
  // refuse, and passkeysAvailable() is false.
  passkeys: PasskeyPrompt? = null,
) {
  // Swift never sees the defaults above: Kotlin/Native exports one initializer
  // with every parameter, so the plain two-argument form is spelled out here.
  public constructor(config: PolarisConfig, store: TokenStore) : this(config, store, HttpClient())

  private val api = PolarisHttp(config, http)
  private val state = PolarisState(store, api.json)
  private val tokens = TokenManager(api, state)
  private val signIn = SignInClient(api, state, passkeys)
  private val accountPasskeys = AccountPasskeys(api, state, passkeys)
  private val profiles = ProfileClient(api, tokens, state)

  @Throws(Exception::class)
  public suspend fun terms(): Terms = signIn.terms()

  /** Sends a code to a +86 phone number or an email address. Solves a proof of work first, which takes about a second. */
  @Throws(Exception::class)
  public suspend fun sendCode(identifier: String, termsVersion: String): CodeSent =
    signIn.sendCode(identifier, termsVersion)

  /** Sends a code within [session], after [SignInStep.PhoneRequired]. */
  @Throws(Exception::class)
  public suspend fun sendCode(identifier: String, session: AuthSession): CodeSent =
    signIn.sendCode(identifier, session)

  /**
   * Sends the 两步验证 code to the User's phone number or email, after
   * [SignInStep.TwoFactorCodeRequired] or [SignInStep.TwoFactorChoice]; enter it
   * with [verifyCode]. No proof of work. A send limit hit throws
   * `invalid_request` and keeps [session].
   */
  @Throws(Exception::class)
  public suspend fun sendTwoFactorCode(session: AuthSession, method: TwoFactorMethod): CodeSent =
    signIn.sendTwoFactorCode(session, method)

  @Throws(Exception::class)
  public suspend fun verifyCode(session: AuthSession, code: String): SignInStep =
    signIn.verifyCode(session, code)

  /**
   * Sets the User's own password after [SignInStep.PasswordRequired], on the
   * same [session] and with no proof of work. Polaris activates the account
   * and carries on with the next step or signs the User in. A password it
   * refuses throws `invalid_request` and keeps [session].
   */
  @Throws(Exception::class)
  public suspend fun setPassword(session: AuthSession, password: String): SignInStep =
    signIn.setPassword(session, password)

  /** Enters a code from the User's authenticator, after [SignInStep.TotpRequired]. */
  @Throws(Exception::class)
  public suspend fun verifyTotp(session: AuthSession, code: String): SignInStep =
    signIn.verifyTotp(session, code)

  /** Enters one of the User's 恢复码 instead of a TOTP code, after [SignInStep.TotpRequired]. */
  @Throws(Exception::class)
  public suspend fun verifyRecoveryCode(session: AuthSession, code: String): SignInStep =
    signIn.verifyRecoveryCode(session, code)

  /**
   * Does 两步验证 with a Passkey through the system sheet, after
   * [SignInStep.PasskeyRequired] or [SignInStep.TwoFactorChoice]. A rejected
   * assertion throws `invalid_request` but keeps [session]: call this again.
   * Dismissing the sheet throws [PolarisException.PASSKEY_CANCELLED].
   */
  @Throws(Exception::class)
  public suspend fun verifyPasskey(session: AuthSession): SignInStep = signIn.verifyPasskey(session)

  /** Signs in with an Identifier (username, phone number or email) and its password. */
  @Throws(Exception::class)
  public suspend fun signInWithPassword(identifier: String, password: String, termsVersion: String): SignInStep =
    signIn.signInWithPassword(identifier, password, termsVersion)

  /**
   * Signs in at the Provider [provider] (its Provider ID) with what its SDK
   * gave the App, which this SDK forwards as is: for Sign in with Apple, the
   * `authorizationCode` of the credential. Throws `invalid_grant` when the
   * Provider turns it down: have the User sign in with it again.
   */
  @Throws(Exception::class)
  public suspend fun signInWithProvider(provider: String, authorizationCode: String, termsVersion: String): SignInStep =
    signIn.signInWithProvider(provider, authorizationCode, termsVersion)

  /** Whether this device can do Passkeys; the App hides its Passkey entry when it cannot. */
  public fun passkeysAvailable(): Boolean = accountPasskeys.passkeysAvailable()

  /**
   * Signs in with a Passkey in two round trips: the SDK asks Polaris for
   * the assertion options, hands them to the system sheet, and submits what
   * the sheet produced. The User sees one system prompt and nothing else.
   * Dismissing it throws [PolarisException.PASSKEY_CANCELLED], which is not
   * a failure: leave the sign-in as it was.
   */
  @Throws(Exception::class)
  public suspend fun signInWithPasskey(termsVersion: String): SignInStep =
    signIn.signInWithPasskey(termsVersion)

  /** Sends a code for signing in to the account center, the way [sendCode] does for the App. */
  @Throws(Exception::class)
  public suspend fun sendAccountCode(identifier: String, termsVersion: String): CodeSent =
    signIn.sendAccountCode(identifier, termsVersion)

  /** Signs in to the account center with an Identifier and its password, the way [signInWithPassword] does for the App. */
  @Throws(Exception::class)
  public suspend fun signInForAccountWithPassword(identifier: String, password: String, termsVersion: String): SignInStep =
    signIn.signInForAccountWithPassword(identifier, password, termsVersion)

  /** Signs in to the account center with a Passkey; [signInWithPasskey] for what the App itself signs in as. */
  @Throws(Exception::class)
  public suspend fun signInForAccountWithPasskey(termsVersion: String): SignInStep =
    signIn.signInForAccountWithPasskey(termsVersion)

  /**
   * Adds a Passkey to the User's account, through the system sheet. Needs an
   * account center session — [signInForAccountWithPasskey], [sendAccountCode]
   * or [signInForAccountWithPassword] — from the last 10 minutes; without one
   * it throws [PolarisException.REAUTHENTICATE]. Dismissing the sheet
   * throws [PolarisException.PASSKEY_CANCELLED].
   */
  @Throws(Exception::class)
  public suspend fun addPasskey(): Passkey = accountPasskeys.addPasskey()

  /** The current tokens, or null when signed out. The access token may have expired: use [accessToken] to call APIs. */
  public suspend fun tokens(): Tokens? = tokens.tokens()

  /**
   * A live access token, refreshed when it has under 30 seconds left. While
   * one refresh is under way, other callers wait for it rather than refresh
   * again. Throws [PolarisException.SIGNED_OUT] once the Session is gone.
   */
  @Throws(Exception::class)
  public suspend fun accessToken(): String = tokens.accessToken()

  /** Ends the Session on the server, best effort, and forgets the tokens whatever happens. */
  @Throws(Exception::class)
  public suspend fun signOut(): Unit = tokens.signOut()

  /**
   * Deletes the User's account at once and signs out. Needs a sign-in in
   * the last 10 minutes, else throws [PolarisException.REAUTHENTICATE]:
   * confirm with the User, sign them in again, and call this again.
   */
  @Throws(Exception::class)
  public suspend fun deleteAccount(): Unit = tokens.deleteAccount()

  /**
   * Deletes a 待激活 User's account after [SignInStep.PasswordRequired]. The
   * account has no token to call [deleteAccount] with, so it is deleted on
   * [session] itself. Polaris answers `access_denied`, which means the
   * account is gone: local tokens are cleared. Any other error is thrown.
   */
  @Throws(Exception::class)
  public suspend fun deletePendingAccount(session: AuthSession): Unit = signIn.deletePendingAccount(session)

  /**
   * Sets the User's nickname, trimmed; an empty one clears it. At most 32
   * characters and no control characters, else throws [PolarisException]
   * `invalid_request` with the reason to show.
   */
  @Throws(Exception::class)
  public suspend fun setNickname(nickname: String): Profile = profiles.setNickname(nickname)

  /**
   * Changes the fields [patch] sets. A field Polaris refuses (too long, not
   * an http(s) URL, not a date, time zone or language tag) throws
   * [PolarisException] `invalid_request` with the reason to show.
   */
  @Throws(Exception::class)
  public suspend fun updateProfile(patch: ProfilePatch): Profile = profiles.updateProfile(patch)

  /**
   * Uploads [image] (JPEG, PNG or WebP bytes, at most 5 MB) as the User's
   * avatar; Polaris crops it square and keeps a 512×512 JPEG. A file that is
   * not one throws [PolarisException] `invalid_request`.
   */
  @Throws(Exception::class)
  public suspend fun uploadAvatar(image: ByteArray): Profile = profiles.uploadAvatar(image)

  /** Removes the User's avatar. */
  @Throws(Exception::class)
  public suspend fun removeAvatar(): Profile = profiles.removeAvatar()
}
