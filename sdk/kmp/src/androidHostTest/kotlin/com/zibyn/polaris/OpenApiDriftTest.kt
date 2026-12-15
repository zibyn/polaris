package com.zibyn.polaris

import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.fail

// internal/login/challenge.openapi.json is the direct auth API's contract;
// these keep the KMP models and the next/methods values it accepts from
// drifting from it (audit finding 24).
class OpenApiDriftTest {
  private val doc: JsonObject by lazy {
    Json.parseToJsonElement(repoFile("internal/login/challenge.openapi.json").readText()).jsonObject
  }
  private val schemas: JsonObject
    get() = doc.getValue("components").jsonObject.getValue("schemas").jsonObject
  private val challengeProperties: JsonObject
    get() = doc.getValue("paths").jsonObject
      .getValue("/v1/auth/challenge").jsonObject
      .getValue("post").jsonObject
      .getValue("requestBody").jsonObject
      .getValue("content").jsonObject
      .getValue("application/x-www-form-urlencoded").jsonObject
      .getValue("schema").jsonObject
      .getValue("properties").jsonObject
  private val errorProperties: JsonObject
    get() = schemas.getValue("Error").jsonObject.getValue("properties").jsonObject

  @Test
  fun modelsMatchOpenApiSchemas() {
    compareFields("Profile", schemaProperties("Profile"), Profile.serializer().descriptor)
    compareFields("ProfilePatch", schemaProperties("ProfilePatch"), ProfilePatch.serializer().descriptor)
    val address = schemas.getValue("Profile").jsonObject.getValue("properties").jsonObject
      .getValue("address").jsonObject.getValue("properties").jsonObject
    compareFields("Address", address.keys.toList(), Address.serializer().descriptor)
    val terms = doc.getValue("paths").jsonObject.getValue("/v1/auth/terms").jsonObject
      .getValue("get").jsonObject.getValue("responses").jsonObject
      .getValue("200").jsonObject.getValue("content").jsonObject
      .getValue("application/json").jsonObject.getValue("schema").jsonObject
      .getValue("properties").jsonObject
    compareFields("Terms", terms.keys.toList(), Terms.serializer().descriptor)
  }

  @Test
  fun everyNextValueInOpenApiIsUnderstood() = runTest {
    val nextValues = strings(errorProperties.getValue("next").jsonObject.getValue("enum"))
    val methods = strings(errorProperties.getValue("methods").jsonObject.getValue("items").jsonObject.getValue("enum"))
    for (next in nextValues) {
      val result = try {
        outcomeFor(next, methods)
      } catch (e: PolarisException) {
        fail("next '$next' from challenge.openapi.json is not supported: ${e.error}: ${e.description}")
      }
      when (next) {
        "code" -> assertEquals("s1", assertIs<CodeSent>(result).session.id)
        "phone" -> assertIs<SignInStep.PhoneRequired>(result)
        "password" -> assertIs<SignInStep.PasswordRequired>(result)
        "totp" -> assertIs<SignInStep.TotpRequired>(result)
        "passkey" -> assertIs<SignInStep.PasskeyRequired>(result)
        "sms" -> assertEquals(TwoFactorMethod.SMS, assertIs<SignInStep.TwoFactorCodeRequired>(result).method)
        "email" -> assertEquals(TwoFactorMethod.EMAIL, assertIs<SignInStep.TwoFactorCodeRequired>(result).method)
        "two_factor" -> {
          val choice = assertIs<SignInStep.TwoFactorChoice>(result)
          assertEquals(methods.sorted(), choice.methods.map { it.wire }.sorted(), "two_factor methods drifted from challenge.openapi.json")
        }
        else -> fail("challenge.openapi.json added next '$next'; teach the KMP SDK and this test about it")
      }
    }
  }

  @Test
  fun twoFactorRequestValuesAreKnownMethods() {
    val twoFactor = strings(challengeProperties.getValue("two_factor").jsonObject.getValue("enum"))
    assertEquals(
      setOf(TwoFactorMethod.SMS.wire, TwoFactorMethod.EMAIL.wire),
      twoFactor.toSet(),
      "two_factor request values drifted from challenge.openapi.json",
    )
  }

  private suspend fun outcomeFor(next: String, methods: List<String>): Any {
    val server = FakeServer()
    server.handlers["/altcha/challenge"] = { json(solvableChallenge) }
    val body = if (next == "two_factor") {
      val encoded = methods.joinToString(",", prefix = "[", postfix = "]") { "\"$it\"" }
      """{"error":"insufficient_authorization","auth_session":"s1","next":"two_factor","methods":$encoded}"""
    } else {
      insufficient("s1", next)
    }
    if (next == "code") {
      server.handlers["/v1/auth/challenge"] = { json(body, HttpStatusCode.Forbidden) }
      return server.auth().sendCode("a@example.com", termsVersion = "")
    }
    server.handlers["/v1/auth/challenge"] = { form ->
      when {
        form["username"] != null -> json(insufficient("s1", "totp"), HttpStatusCode.Forbidden)
        else -> json(body, HttpStatusCode.Forbidden)
      }
    }
    val auth = server.auth()
    val session = assertIs<SignInStep.TotpRequired>(auth.signInWithPassword("alice", "pw", termsVersion = "")).session
    return auth.verifyCode(session, "123456")
  }

  private fun schemaProperties(name: String): List<String> =
    schemas.getValue(name).jsonObject.getValue("properties").jsonObject.keys.toList()

  private fun compareFields(what: String, spec: List<String>, descriptor: SerialDescriptor) {
    val kmp = (0 until descriptor.elementsCount).map { descriptor.getElementName(it) }
    assertEquals(spec.sorted(), kmp.sorted(), "KMP $what fields drifted from challenge.openapi.json")
  }

  private fun strings(element: kotlinx.serialization.json.JsonElement): List<String> =
    element.jsonArray.map { it.jsonPrimitive.content }
}
