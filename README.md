# atvole
## **SLOP JVM ATPROTO OAUTH MIDDLELAYER FOR KASETEX'S PERSONAL PROJECT**
Sign in with atproto (Bluesky, or any PDS) on a JVM server. atvole sits between your sign-in page and atproto oauth:
someone types their handle, comes back from their server, and you get who they are, a verified DID and handle.
Never tokens: atvole is for apps that only need to know who someone is.

- `atvole`: the flow, no web framework. Its only dependency is `kotlinx-serialization-json`. Http is
  `java.net.http`, and ES256 / DPoP use the jdk's own crypto.
- `atvole-ktor`: the sign-in routes for a Ktor server, ready to mount.

JVM 21, Kotlin 2.2. Package `cafe.kasey.atvole`.

## Get it

From [JitPack](https://jitpack.io/#kasetex/atvole):

```kotlin
repositories {
    mavenCentral()
    maven("https://jitpack.io") { content { includeGroupByRegex("com\\.github\\.kasetex.*") } }
}

dependencies {
    implementation("com.github.kasetex.atvole:atvole-ktor:v0.1.0")   // or :atvole for the flow alone
}
```

## What it does

The whole oauth flow runs server-side, as a public client
([atproto oauth spec](https://atproto.com/specs/oauth)):

- **Input.** It takes a handle (`@` optional), a DID, or a server (`bsky.social`, `https://…`). A name that isn't a
  handle is tried as a server.
- **Resolution.** Handle → DID (DNS `_atproto` TXT, then `/.well-known/atproto-did`) → DID document (`did:plc` via
  plc.directory, `did:web`) → PDS → authorization server. The server's metadata is checked: issuer, PAR, S256, ES256
  DPoP, public clients, `iss` in responses, client metadata documents.
- **Authorization request.** A pushed authorization request with PKCE (S256) and DPoP (ES256). When the server asks
  for a nonce, it retries once.
- **Callback checks.**
  - the state works once and is tied to the browser that started (a cookie)
  - `iss` must match
  - only DPoP tokens with the `atproto` scope are accepted
  - `sub` is re-resolved, and its own PDS must use the same authorization server
  - `sub` must be the DID that was asked for
  - the handle must point back at the DID
- **Tokens.** They are revoked straight away and forgotten.
- **Safety with hosts strangers choose.** Requests to handles, `did:web` hosts and PDSes are https only, to public
  addresses only, with no redirects, short timeouts and a 1 MB cap.

## Ktor

```kotlin
val signIn = Atvole(
    ClientConfig.of(
        publicUrl = "https://example.com",          // or http://127.0.0.1:8080 for local development
        clientName = "example",
        // paths default to /atvole/start, /atvole/callback and /atvole/client-metadata.json
    ),
)

routing {
    atvole(signIn, onFailed = { message -> respondRedirect("/?signin_error=${encode(message)}") }) { who ->
        // who.did never changes; who.handle can. who.profile() fetches their bluesky name, bio and avatar.
        startYourOwnSession(who.did)
        respondRedirect("/")
    }
}
```

Your sign-in page then needs only a handle field:

```html
<form method="post" action="/atvole/start"><input name="handle"><button>continue</button></form>
```

For a page driven by a script, POST `{"handle": "…"}` as json to the same path. It answers `{"url": "…"}`, which you
send the browser to, or `{"error": "…"}` with status 400.

## Without Ktor

```kotlin
val start = signIn.start(handle)            // keep start.state with the browser (an http-only cookie), redirect to start.redirectUrl
// …the browser comes back to the callback path…
val who = signIn.finish(queryParams, stateFromCookie)   // throws AtvoleException with a message fit to show
```

Serve `config.metadataJson` as `application/json` at `config.metadataPath` (https apps only).

## Running more than one server process

Pending sign-ins wait in a `PendingStore` between `start` and `finish`. `InMemoryPendingStore` suits a single
process. For more than one, implement `PendingStore` over a shared table; `PendingSignIn.toJson()` and `fromJson()`
are there for that. A pending sign-in holds a one-time private key, so keep the table server-side.

## Local development

Use `publicUrl = "http://127.0.0.1:<port>"`. atvole then signs in as atproto's loopback client, with no metadata
document. Open your app at 127.0.0.1, not `localhost`, so the callback lands on the same host as your cookies.

## Testing your app

Implement `SignInFlow`, the interface `Atvole` implements, with a fake. `SignedIn.of(did, handle)` makes the result.

## Develop

```sh
./gradlew test                    # the flow runs end to end against a fake PDS and authorization server
./gradlew publishToMavenLocal     # cafe.kasey:atvole and cafe.kasey:atvole-ktor 0.1.0, for trying changes locally
```

## Not yet

Bluesky asks for consent at every sign-in for public clients; a confidential client (`private_key_jwt`) would avoid
that. Keeping tokens to act on someone's PDS is out of scope for now.
