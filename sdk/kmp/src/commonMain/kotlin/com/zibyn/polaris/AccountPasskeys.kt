package com.zibyn.polaris

import io.ktor.client.request.bearerAuth
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

// Adding a Passkey through the account center's Account API.
internal class AccountPasskeys(
  private val api: PolarisHttp,
  private val state: PolarisState,
  private val passkeys: PasskeyPrompt?,
) {
  fun passkeysAvailable(): Boolean = passkeys?.available ?: false

  /**
   * Adds a Passkey to the User's account, through the system sheet. Needs an
   * account center session from the last 10 minutes; without one it throws
   * [PolarisException.REAUTHENTICATE]. Dismissing the sheet throws
   * [PolarisException.PASSKEY_CANCELLED].
   */
  suspend fun addPasskey(): Passkey {
    val prompt = systemPasskeys(passkeys)
    val token = state.mutex.withLock { accountAccessToken() }
    val begin = api.http.post("${api.issuer}/v1/account/passkeys/options") { bearerAuth(token) }
    if (begin.status == HttpStatusCode.Forbidden) throw api.reauthenticated(begin)
    val options = api.decode<PasskeyOptionsResponse>(begin).options.underPublicKey()
    val registration = prompt.create(options) ?: throw PolarisException(PolarisException.PASSKEY_CANCELLED)
    val r = api.http.post("${api.issuer}/v1/account/passkeys") {
      bearerAuth(token)
      contentType(ContentType.Application.Json)
      setBody(registration)
    }
    if (r.status == HttpStatusCode.Forbidden) throw api.reauthenticated(r)
    return api.decode<Passkey>(r)
  }

  // Call with the mutex held. The account center's token, which the Account
  // API takes; in memory only, so it is either from this run or gone.
  private fun accountAccessToken(): String {
    val t = state.account()
    if (t != null && t.expiresAt - 30 > api.now()) return t.accessToken
    state.saveAccount(null)
    throw api.reauthenticate()
  }
}

@Serializable
internal class PasskeyOptionsResponse(val options: JsonElement)
