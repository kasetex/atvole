# atproto-oauth-kt

A small Kotlin client for [atproto OAuth](https://atproto.com/specs/oauth), for servers (Ktor client, JVM 21).
It runs the whole flow server-side as a public client:

- resolves a handle (DNS `_atproto` TXT, then `/.well-known/atproto-did`) → DID (`did:plc` via plc.directory,
  `did:web`) → PDS, checking the handle both ways
- finds the authorization server (`/.well-known/oauth-protected-resource` → `/.well-known/oauth-authorization-server`)
  and checks its metadata (issuer, PAR, ES256 DPoP, atproto scope, client metadata documents)
- pushed authorization request with PKCE (S256) and DPoP (ES256), retrying on `use_dpop_nonce`
- on callback: one-use state, `iss` check, code → tokens, and verification that `sub` is hosted by that same
  authorization server (and is the handle's DID when the sign-in started from a handle)
- refresh, and DPoP proofs (with `ath`) for calling the PDS yourself
- fetches from user-chosen hosts are https-only, refuse private addresses, cap response size and never follow redirects

## Use

```kotlin
val config = ClientConfig.web(
    clientId = "https://example.com/oauth/client-metadata.json",
    redirectUri = "https://example.com/oauth/callback",
    clientName = "example",
)
// or, for local development without a domain:
// val config = ClientConfig.loopback("http://127.0.0.1:8080/oauth/callback")

val oauth = AtprotoOAuthClient(config, InMemoryStateStore(), SafeFetch(defaultHttpClient()))

// serve config.metadataJson() as application/json at the client id url

// sign-in: send the person to this url
val url = oauth.authorize("alice.bsky.social")     // a handle, a DID, or their server's https url

// callback: pass the query parameters
val (session, _) = oauth.callback(queryParameters)  // session.did is who signed in
```

`StateStore` holds each pending sign-in between the redirect and the callback; use your own (a database table) when
you run more than one server process. `OAuthSession` holds the tokens and the private DPoP key: store it securely, or
throw it away if you only needed to know who signed in.

## Develop

```sh
./gradlew test
```

The tests run the flow end to end against a fake PDS and authorization server (`FlowTest`).
