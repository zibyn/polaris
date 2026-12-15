package com.zibyn.polaris

import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.ParametersBuilder
import io.ktor.http.isSuccess
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

// The direct auth API's sign-in state machine: challenge requests, the
// switch on next, code sending, Passkey sign-in and pending-account delete.
internal class SignInClient(
  private val api: PolarisHttp,
  private val state: PolarisState,
  private val passkeys: PasskeyPrompt?,
) {
  suspend fun terms(): Terms = api.decode(api.http.get("${api.issuer}/v1/auth/terms"))

  suspend fun sendCode(identifier: String, termsVersion: String): CodeSent =
    sendCode(identifier, null, termsVersion)

  suspend fun sendCode(identifier: String, session: AuthSession): CodeSent =
    sendCode(identifier, session, session.termsVersion)

  private suspend fun sendCode(
    identifier: String,
    session: AuthSession?,
    termsVersion: String,
    asAccount: Boolean = false,
  ): CodeSent {
    val altcha = altcha()
    return challenge(session, termsVersion, asAccount) {
      append("identifier", identifier)
      append("altcha", altcha)
    }.codeSent("sending a code signed in")
  }

  suspend fun sendTwoFactorCode(session: AuthSession, method: TwoFactorMethod): CodeSent =
    challenge(session, session.termsVersion) { append("two_factor", method.wire) }
      .codeSent("sending a 两步验证 code did not ask for it")

  suspend fun verifyCode(session: AuthSession, code: String): SignInStep =
    challenge(session, session.termsVersion) { append("code", code) }.step()

  suspend fun setPassword(session: AuthSession, password: String): SignInStep =
    challenge(session, session.termsVersion) { append("password", password) }.step()

  suspend fun verifyTotp(session: AuthSession, code: String): SignInStep =
    challenge(session, session.termsVersion) { append("totp", code) }.step()

  suspend fun verifyRecoveryCode(session: AuthSession, code: String): SignInStep =
    challenge(session, session.termsVersion) { append("recovery_code", code) }.step()

  suspend fun verifyPasskey(session: AuthSession): SignInStep {
    val prompt = systemPasskeys(passkeys)
    val begin = api.http.submitForm("${api.issuer}/v1/auth/challenge", Parameters.build {
      append("client_id", api.clientId(session.account))
      append("terms_version", session.termsVersion)
      append("auth_session", session.id)
      append("passkey", "begin")
    })
    val assertion = prompt.get(api.decode<PasskeyBeginResponse>(begin).options.underPublicKey())
      ?: throw PolarisException(PolarisException.PASSKEY_CANCELLED)
    return challenge(session, session.termsVersion) { append("passkey", assertion) }.step()
  }

  suspend fun signInWithPassword(identifier: String, password: String, termsVersion: String): SignInStep =
    passwordSignIn(identifier, password, termsVersion, asAccount = false)

  private suspend fun passwordSignIn(
    identifier: String,
    password: String,
    termsVersion: String,
    asAccount: Boolean,
  ): SignInStep {
    val altcha = altcha()
    return challenge(null, termsVersion, asAccount) {
      append("username", identifier)
      append("password", password)
      append("altcha", altcha)
    }.step()
  }

  suspend fun signInWithProvider(provider: String, authorizationCode: String, termsVersion: String): SignInStep =
    challenge(null, termsVersion) {
      append("provider", provider)
      append("authorization_code", authorizationCode)
    }.step()

  // About a second of hashing: off the caller's (often the main) thread.
  private suspend fun altcha(): String {
    val challenge = api.http.get("${api.issuer}/altcha/challenge").bodyAsText()
    return withContext(Dispatchers.Default) { solveAltcha(challenge) }
  }

  suspend fun signInWithPasskey(termsVersion: String): SignInStep =
    passkeySignIn(termsVersion, asAccount = false)

  suspend fun sendAccountCode(identifier: String, termsVersion: String): CodeSent =
    sendCode(identifier, session = null, termsVersion, asAccount = true)

  suspend fun signInForAccountWithPassword(identifier: String, password: String, termsVersion: String): SignInStep =
    passwordSignIn(identifier, password, termsVersion, asAccount = true)

  suspend fun signInForAccountWithPasskey(termsVersion: String): SignInStep =
    passkeySignIn(termsVersion, asAccount = true)

  private suspend fun passkeySignIn(termsVersion: String, asAccount: Boolean): SignInStep {
    val prompt = systemPasskeys(passkeys)
    val verifier = api.newVerifier()
    val begin = api.http.submitForm("${api.issuer}/v1/auth/challenge", Parameters.build {
      firstStep(verifier, termsVersion, asAccount)
      append("passkey", "begin")
    })
    val started = api.decode<PasskeyBeginResponse>(begin)
    val assertion = prompt.get(started.options.underPublicKey())
      ?: throw PolarisException(PolarisException.PASSKEY_CANCELLED)
    return challenge(AuthSession(started.authSession, verifier, termsVersion, asAccount), termsVersion) {
      append("passkey", assertion)
    }.step()
  }

  // The first request of a sign-in: everything but the credentials themselves.
  private fun ParametersBuilder.firstStep(verifier: String, termsVersion: String, asAccount: Boolean) {
    append("client_id", api.clientId(asAccount))
    append("terms_version", termsVersion)
    append("response_type", "code")
    append("scope", if (asAccount) ACCOUNT_SCOPE else api.config.scope)
    append("code_challenge", base64Url.encode(sha256(verifier.encodeToByteArray())))
    append("code_challenge_method", "S256")
  }

  private suspend fun challenge(
    session: AuthSession?,
    termsVersion: String,
    asAccount: Boolean = false,
    step: ParametersBuilder.() -> Unit,
  ): ChallengeOutcome {
    val onAccount = session?.account ?: asAccount
    val verifier = session?.verifier ?: api.newVerifier()
    val r = api.http.submitForm("${api.issuer}/v1/auth/challenge", Parameters.build {
      if (session != null) {
        append("client_id", api.clientId(onAccount))
        append("terms_version", termsVersion)
        append("auth_session", session.id)
      } else {
        firstStep(verifier, termsVersion, onAccount)
      }
      step()
    })
    if (r.status == HttpStatusCode.Forbidden) {
      val body = r.bodyAsText()
      val e = api.json.decodeFromString<ErrorResponse>(body)
      if (e.error == "insufficient_authorization" && e.authSession != null) {
        val next = AuthSession(e.authSession, verifier, termsVersion, onAccount)
        // Unknown values come from a newer server: fail rather than guess (ADR 0010).
        return when (e.next) {
          "code" -> ChallengeOutcome.Sent(CodeSent(next))
          "phone" -> ChallengeOutcome.Next(SignInStep.PhoneRequired(next))
          "password" -> ChallengeOutcome.Next(SignInStep.PasswordRequired(next))
          "two_factor" -> {
            // methods values this SDK does not know are ignored (docs/sdk-behavior.md).
            val known = e.methods.mapNotNull { m -> TwoFactorMethod.entries.find { it.wire == m } }.distinct()
            when (known.size) {
              0 -> throw PolarisException(PolarisException.UNSUPPORTED_STEP, "no 两步验证 method this SDK version supports: ${e.methods}")
              1 -> ChallengeOutcome.Next(twoFactorStep(next, known.single()))
              else -> ChallengeOutcome.Next(SignInStep.TwoFactorChoice(next, known))
            }
          }
          else -> TwoFactorMethod.entries.find { it.wire == e.next }?.let { ChallengeOutcome.Next(twoFactorStep(next, it)) }
            ?: throw PolarisException(PolarisException.UNSUPPORTED_STEP, "next step not supported by this SDK version: ${e.next}")
        }
      }
      throw api.errorOf(r, body)
    }
    val code = api.decode<CodeResponse>(r).authorizationCode
    val t = api.tokenRequest(api.clientId(onAccount)) {
      append("grant_type", "authorization_code")
      append("code", code)
      append("code_verifier", verifier)
    }
    state.mutex.withLock { if (onAccount) state.saveAccount(t) else state.save(t) }
    return ChallengeOutcome.Next(SignInStep.SignedIn)
  }

  private fun twoFactorStep(session: AuthSession, method: TwoFactorMethod): SignInStep = when (method) {
    TwoFactorMethod.TOTP -> SignInStep.TotpRequired(session)
    TwoFactorMethod.PASSKEY -> SignInStep.PasskeyRequired(session)
    TwoFactorMethod.SMS, TwoFactorMethod.EMAIL -> SignInStep.TwoFactorCodeRequired(session, method)
  }

  /**
   * Deletes a 待激活 User's account after [SignInStep.PasswordRequired]. The
   * account has no token to call [Polaris.deleteAccount] with, so it is
   * deleted on [session] itself. Polaris answers `access_denied`, which means
   * the account is gone: local tokens are cleared. Any other error is thrown.
   */
  suspend fun deletePendingAccount(session: AuthSession) {
    state.mutex.withLock {
      val r = api.http.submitForm("${api.issuer}/v1/auth/challenge", Parameters.build {
        append("client_id", api.clientId(session.account))
        append("terms_version", session.termsVersion)
        append("auth_session", session.id)
        append("delete", "true")
      })
      if (!r.status.isSuccess()) {
        val body = r.bodyAsText()
        val e = runCatching { api.json.decodeFromString<ErrorResponse>(body) }.getOrNull()
        if (e?.error != "access_denied") throw api.errorOf(r, body)
      }
      state.clear()
    }
  }
}

// The challenge endpoint answers either the next SignInStep or, after a code
// is sent, the CodeSent result.
internal sealed interface ChallengeOutcome {
  data class Next(val step: SignInStep) : ChallengeOutcome
  data class Sent(val sent: CodeSent) : ChallengeOutcome
}

// A verify* answer never sends a code: only the send calls do.
private fun ChallengeOutcome.step(): SignInStep = when (this) {
  is ChallengeOutcome.Next -> step
  is ChallengeOutcome.Sent -> throw PolarisException("unexpected_response", "server asked for a code after a step")
}

private fun ChallengeOutcome.codeSent(message: String): CodeSent =
  (this as? ChallengeOutcome.Sent)?.sent ?: throw PolarisException("unexpected_response", message)

@Serializable
internal class PasskeyBeginResponse(
  @SerialName("auth_session") val authSession: String,
  val options: JsonElement,
)

@Serializable
internal class CodeResponse(@SerialName("authorization_code") val authorizationCode: String)
