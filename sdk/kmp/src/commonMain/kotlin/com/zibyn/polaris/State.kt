package com.zibyn.polaris

import kotlinx.coroutines.sync.Mutex
import kotlinx.serialization.json.Json

// The shared mutable state: one owner of the App's tokens, the account
// center's session and the mutex that serializes them.
internal class PolarisState(
  private val store: TokenStore,
  private val json: Json,
) {
  // Guards the tokens: one refresh at a time, and sign-in, sign-out and
  // deletion never interleave with one.
  val mutex = Mutex()
  private var loaded = false
  private var current: Tokens? = null
  // The account center's session (docs/sdk-behavior.md#passkey): in memory
  // only, because everything that uses it — adding a Passkey — needs a
  // sign-in from the last 10 minutes anyway.
  private var account: Tokens? = null

  // Call with the mutex held.
  fun load(): Tokens? {
    if (!loaded) {
      current = store.read()?.let { runCatching { json.decodeFromString<Tokens>(it) }.getOrNull() }
      loaded = true
    }
    return current
  }

  // Memory first: should the store fail, this instance still holds the
  // rotated refresh token and won't reuse the spent one.
  fun save(t: Tokens?) {
    current = t
    loaded = true
    store.write(t?.let { json.encodeToString(it) })
  }

  fun saveAccount(t: Tokens?) {
    account = t
  }

  fun account(): Tokens? = account

  // Call with the mutex held.
  fun clear() {
    save(null)
    account = null
  }
}
