package com.zibyn.polaris

import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class CodeSentTest {
  @Test
  fun sendingALoginCodeReturnsCodeSent() = runTest {
    val server = FakeServer()
    server.handlers["/altcha/challenge"] = { json(solvableChallenge) }
    server.handlers["/v1/auth/challenge"] = { json(insufficient("s1", "code"), HttpStatusCode.Forbidden) }

    val sent: CodeSent = server.auth().sendCode("a@example.com", termsVersion = "2026-01")

    assertEquals("s1", sent.session.id)
  }

  @Test
  fun sendingATwoFactorCodeReturnsCodeSent() = runTest {
    val server = FakeServer()
    server.handlers["/altcha/challenge"] = { json(solvableChallenge) }
    server.handlers["/v1/auth/challenge"] = { form ->
      when {
        form["username"] != null -> json(insufficient("s1", "sms"), HttpStatusCode.Forbidden)
        form["two_factor"] == "sms" -> json(insufficient("s1", "code"), HttpStatusCode.Forbidden)
        else -> error("unexpected $form")
      }
    }
    val auth = server.auth()
    val step = assertIs<SignInStep.TwoFactorCodeRequired>(auth.signInWithPassword("alice", "pw", termsVersion = ""))

    val sent: CodeSent = auth.sendTwoFactorCode(step.session, step.method)

    assertEquals("s1", sent.session.id)
  }

  @Test
  fun signInStepIsExhaustiveWithoutCodeSent() {
    assertEquals("signed in", describe(SignInStep.SignedIn))
  }

  private fun describe(step: SignInStep): String = when (step) {
    SignInStep.SignedIn -> "signed in"
    is SignInStep.PhoneRequired -> "phone"
    is SignInStep.PasswordRequired -> "password"
    is SignInStep.TotpRequired -> "totp"
    is SignInStep.PasskeyRequired -> "passkey"
    is SignInStep.TwoFactorCodeRequired -> "two factor code"
    is SignInStep.TwoFactorChoice -> "two factor choice"
  }
}
