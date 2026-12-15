package com.zibyn.polaris

import io.ktor.client.HttpClient
import io.ktor.client.plugins.UserAgent
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.Parameters
import io.ktor.http.ParametersBuilder
import io.ktor.http.isSuccess
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.uuid.Uuid

internal const val ACCOUNT_SCOPE = "openid"

internal val base64Url = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

// The shared HTTP client: the issuer URL, JSON, error decoding, token requests
// and the PKCE verifier all services use.
internal class PolarisHttp(config: PolarisConfig, http: HttpClient) {
  // The App's client with the SDK's User-Agent on top: the account center
  // shows the Session by it.
  internal val http: HttpClient = http.config { install(UserAgent) { agent = userAgent(currentDevice()) } }
  internal val issuer: String = config.issuer.trimEnd('/')
  internal val json: Json = Json { ignoreUnknownKeys = true }
  internal val config: PolarisConfig = config

  internal fun clientId(asAccount: Boolean): String =
    if (asAccount) PolarisConfig.ACCOUNT_CLIENT_ID else config.clientId

  internal suspend fun tokenRequest(clientId: String, grant: ParametersBuilder.() -> Unit): Tokens {
    val r = http.submitForm("$issuer/token", Parameters.build {
      grant()
      append("client_id", clientId)
    })
    val t = decode<TokenResponse>(r)
    return Tokens(t.accessToken, t.refreshToken, t.idToken, now() + t.expiresIn)
  }

  internal suspend inline fun <reified T> decode(r: HttpResponse): T {
    val body = r.bodyAsText()
    if (r.status.isSuccess()) return if (T::class == Unit::class) Unit as T else json.decodeFromString(body)
    throw errorOf(r, body)
  }

  // The direct auth API answers OAuth errors (error / error_description), the
  // Account API Huma errors (title / detail).
  internal fun errorOf(r: HttpResponse, body: String): PolarisException {
    val e = runCatching { json.decodeFromString<ErrorResponse>(body) }.getOrNull()
    return PolarisException(
      e?.error ?: "http_${r.status.value}",
      e?.description ?: e?.detail ?: e?.title,
    )
  }

  // The Account API refuses a sign-in older than 10 minutes with a 403.
  internal suspend fun reauthenticated(r: HttpResponse): PolarisException =
    reauthenticate(errorOf(r, r.bodyAsText()))

  internal fun reauthenticate(from: PolarisException? = null) =
    PolarisException(PolarisException.REAUTHENTICATE, from?.description ?: "sign in to the account center first")

  internal fun signedOut() = PolarisException(PolarisException.SIGNED_OUT)

  internal fun now(): Long = Clock.System.now().epochSeconds

  // RFC 7636: 43 base64url characters. Uuid.random() is cryptographically
  // secure on every platform; two give 244 random bits (each fixes 6).
  internal fun newVerifier(): String = base64Url.encode(Uuid.random().toByteArray() + Uuid.random().toByteArray())
}

// The system sheets take the options the browser would put under publicKey;
// Polaris answers with the PublicKeyCredential*OptionsJSON wrapped in it.
internal fun JsonElement.underPublicKey(): String =
  (this as? JsonObject)?.get("publicKey")?.toString() ?: toString()

@Serializable
internal class TokenResponse(
  @SerialName("access_token") val accessToken: String,
  @SerialName("refresh_token") val refreshToken: String? = null,
  @SerialName("id_token") val idToken: String? = null,
  @SerialName("expires_in") val expiresIn: Long,
)

@Serializable
internal class ErrorResponse(
  // The direct auth API's fields.
  val error: String? = null,
  @SerialName("error_description") val description: String? = null,
  @SerialName("auth_session") val authSession: String? = null,
  val next: String? = null,
  val methods: List<String> = emptyList(),
  // The Account API's (Huma's).
  val title: String? = null,
  val detail: String? = null,
)
