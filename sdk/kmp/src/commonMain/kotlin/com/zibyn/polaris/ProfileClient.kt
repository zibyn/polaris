package com.zibyn.polaris

import io.ktor.client.request.bearerAuth
import io.ktor.client.request.delete
import io.ktor.client.request.patch
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The User's 用户资料, as every Application sees it, named as the OIDC
 * standard claims are; null for unset.
 */
@Serializable
public data class Profile(
  val nickname: String? = null,
  /** The avatar's URL: a 512×512 JPEG, a new URL after every upload. */
  val picture: String? = null,
  val name: String? = null,
  @SerialName("given_name") val givenName: String? = null,
  @SerialName("family_name") val familyName: String? = null,
  @SerialName("middle_name") val middleName: String? = null,
  /** Profile page URL. */
  val profile: String? = null,
  val website: String? = null,
  /** `female`, `male`, or anything else the User says. */
  val gender: String? = null,
  /** `YYYY-MM-DD`, `0000-MM-DD` without the year, or `YYYY` alone. */
  val birthdate: String? = null,
  /** IANA time zone, such as `Asia/Shanghai`. */
  val zoneinfo: String? = null,
  /** BCP 47 language tag, such as `zh-CN`. */
  val locale: String? = null,
  val address: Address? = null,
  /** When 用户资料 last changed, in Unix seconds. */
  @SerialName("updated_at") val updatedAt: Long? = null,
)

/** The address claim (OIDC Core 5.1.1); null for unset. */
@Serializable
public data class Address(
  /** The full address to display; may hold line breaks. */
  val formatted: String? = null,
  @SerialName("street_address") val streetAddress: String? = null,
  /** City. */
  val locality: String? = null,
  /** State, province or prefecture. */
  val region: String? = null,
  @SerialName("postal_code") val postalCode: String? = null,
  /** Country name or code. */
  val country: String? = null,
)

/**
 * A change to 用户资料: null leaves a field as it is, "" clears it, and
 * [address] replaces the whole address (an empty [Address] clears it).
 */
@Serializable
public data class ProfilePatch(
  val nickname: String? = null,
  val name: String? = null,
  @SerialName("given_name") val givenName: String? = null,
  @SerialName("family_name") val familyName: String? = null,
  @SerialName("middle_name") val middleName: String? = null,
  val profile: String? = null,
  val website: String? = null,
  val gender: String? = null,
  val birthdate: String? = null,
  val zoneinfo: String? = null,
  val locale: String? = null,
  val address: Address? = null,
)

// The User's 用户资料 through the direct auth API: setNickname, updateProfile,
// uploadAvatar and removeAvatar.
internal class ProfileClient(
  private val api: PolarisHttp,
  private val tokens: TokenManager,
  private val state: PolarisState,
) {
  suspend fun setNickname(nickname: String): Profile = updateProfile(ProfilePatch(nickname = nickname))

  suspend fun updateProfile(patch: ProfilePatch): Profile = profileCall {
    api.http.patch("${api.issuer}/v1/auth/profile") {
      bearerAuth(it)
      contentType(ContentType.Application.Json)
      setBody(api.json.encodeToString(patch))
    }
  }

  suspend fun uploadAvatar(image: ByteArray): Profile = profileCall {
    api.http.put("${api.issuer}/v1/auth/profile/avatar") {
      bearerAuth(it)
      contentType(ContentType.Application.OctetStream)
      setBody(image)
    }
  }

  suspend fun removeAvatar(): Profile = profileCall {
    api.http.delete("${api.issuer}/v1/auth/profile/avatar") { bearerAuth(it) }
  }

  // A 401 means the Session is gone: forget the tokens.
  private suspend fun profileCall(call: suspend (token: String) -> HttpResponse): Profile {
    val r = call(tokens.accessToken())
    if (r.status == HttpStatusCode.Unauthorized) {
      state.mutex.withLock { state.clear() }
      throw api.signedOut()
    }
    return api.decode<Profile>(r)
  }
}
