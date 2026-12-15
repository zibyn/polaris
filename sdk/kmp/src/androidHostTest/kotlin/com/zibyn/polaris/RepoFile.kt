package com.zibyn.polaris

import java.io.File

// A file from the repository root, found from the test's working directory.
internal fun repoFile(path: String): File {
  val cwd = System.getProperty("user.dir") ?: "."
  var dir: File? = File(cwd).absoluteFile
  while (dir != null) {
    val candidate = File(dir, path)
    if (candidate.exists()) return candidate
    dir = dir.parentFile
  }
  error("cannot find $path from ${System.getProperty("user.dir")}")
}
