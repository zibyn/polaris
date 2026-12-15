package com.zibyn.polaris

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SdkVersionTest {
  @Test
  fun sdkVersionComesFromGradleVersionName() {
    val versionName = repoFile("sdk/kmp/gradle.properties").readLines()
      .map { it.trim() }
      .first { it.startsWith("VERSION_NAME=") }
      .substringAfter("=")

    assertEquals(versionName, SDK_VERSION)
    val ua = userAgent(Device("App", "1.0", "Android", "14", "Pixel"))
    assertTrue(ua.endsWith(" Polaris-KMP/$versionName"), ua)
  }
}
