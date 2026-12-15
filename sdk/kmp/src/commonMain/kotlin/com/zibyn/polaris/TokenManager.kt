package com.zibyn.polaris

import io.ktor.client.request.bearerAuth
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.post
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.isSuccess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

// Token refresh and storage: single-flight refresh under the shared mutex,
// sign-out and account deletion.
internal class TokenManager(
  private val api: PolarisHttp,
  private val state: PolarisState,
) {
  suspend fun tokens(): Tokens? = state.mutex.withLock { state.load() }

  /**
   * A live access token, refreshed when it has under 30 seconds left. While
   * one refresh is under way, other callers wait for it rather than refresh
   * again. Throws [PolarisException.SIGNED_OUT] once the Session is gone.
   */
  suspend fun accessToken(): String = state.mutex.withLock { freshAccessToken() }

  // Call with the mutex held.
  private suspend fun freshAccessToken(): String {
    val t = state.load() ?: throw api.signedOut()
    if (t.expiresAt - 30 > api.now()) return t.accessToken
    val refresh = t.refreshToken ?: run { state.save(null); throw api.signedOut() }
    // Not cancellable: once the server rotates, dropping the answer would
    // leave only the spent token, whose reuse ends the Session.
    return withContext(NonCancellable) {
      val fresh = try {
        api.tokenRequest(api.clientId(false)) {
          append("grant_type", "refresh_token")
          append("refresh_token", refresh)
        }
      } catch (e: PolarisException) {
        // The refresh token is dead: revoked, expired, or reused (which ends
        // the Session on the server). Other failures keep it for a retry.
        if (e.error == "invalid_grant") { state.save(null); throw api.signedOut() }
        throw e
      }
      state.save(fresh.copy(refreshToken = fresh.refreshToken ?: refresh, idToken = fresh.idToken ?: t.idToken))
      fresh.accessToken
    }
  }

  /** Ends the Session on the server, best effort, and forgets the tokens whatever happens. */
  suspend fun signOut(): Unit = state.mutex.withLock {
    val refresh = state.load()?.refreshToken
    try {
      if (refresh != null) {
        api.http.submitForm("${api.issuer}/revoke", Parameters.build {
          append("token", refresh)
          append("token_type_hint", "refresh_token")
          append("client_id", api.config.clientId)
        })
      }
    } catch (e: Exception) {
      if (e is CancellationException) throw e
    } finally {
      state.clear()
    }
  }

  /**
   * Deletes the User's account at once and signs out. Needs a sign-in in
   * the last 10 minutes, else throws [PolarisException.REAUTHENTICATE]:
   * confirm with the User, sign them in again, and call this again.
   */
  suspend fun deleteAccount() {
    state.mutex.withLock {
      val token = freshAccessToken()
      val r = api.http.post("${api.issuer}/v1/auth/delete") { bearerAuth(token) }
      when {
        r.status.isSuccess() -> state.clear()
        r.status == HttpStatusCode.Unauthorized -> {
          val why = r.headers[HttpHeaders.WWWAuthenticate].orEmpty()
          if ("insufficient_user_authentication" in why) throw PolarisException(PolarisException.REAUTHENTICATE)
          state.clear()
          throw api.signedOut()
        }
        else -> api.decode<Unit>(r)
      }
    }
  }
}
