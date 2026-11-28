package cafe.kasey.atproto.oauth

import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import io.ktor.http.parameters
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/**
 * Who this client is. A public, browser-redirect ("web") client that keeps its tokens on the server.
 * Build it with [web] for a real deployment, or [loopback] for local development without a public domain.
 */
public class ClientConfig private constructor(
    public val clientId: String,
    public val redirectUri: String,
    public val scope: String,
    private val clientName: String?,
    private val clientUri: String?,
) {
    public companion object {
        /**
         * A client whose metadata is served at [clientId] (an https url on your own domain, e.g.
         * `https://example.com/oauth/client-metadata.json`); serve [ClientConfig.metadataJson] there.
         * [redirectUri] must be https on the same origin.
         */
        public fun web(clientId: String, redirectUri: String, scope: String = "atproto", clientName: String? = null, clientUri: String? = null): ClientConfig {
            val id = Url(clientId)
            val redirect = Url(redirectUri)
            require(id.protocol.name == "https" && redirect.protocol.name == "https") { "client id and redirect uri must be https" }
            require(id.host == redirect.host) { "the redirect uri must be on the client id's host" }
            require("atproto" in scope.split(' ')) { "the scope must include atproto" }
            return ClientConfig(clientId, redirectUri, scope, clientName, clientUri)
        }

        /**
         * atproto's development client: no metadata document, `client_id` is `http://localhost` with the redirect
         * and scope in its query. [redirectUri] must be `http://127.0.0.1:<port>/…` (or `[::1]`). Servers give such
         * clients short-lived sessions; use it for testing only.
         */
        public fun loopback(redirectUri: String, scope: String = "atproto"): ClientConfig {
            val redirect = Url(redirectUri)
            require(redirect.protocol.name == "http" && (redirect.host == "127.0.0.1" || redirect.host == "[::1]")) {
                "a loopback redirect uri is http://127.0.0.1:<port>/…"
            }
            // the server matches loopback redirects ignoring the port only when the declared one has none
            val declared = URLBuilder(redirectUri).apply { port = 0 }.buildString()
            val id = URLBuilder("http://localhost").apply {
                parameters.append("redirect_uri", declared)
                parameters.append("scope", scope)
            }.buildString()
            return ClientConfig(id, redirectUri, scope, null, null)
        }
    }

    public val isLoopback: Boolean get() = clientId.startsWith("http://localhost")

    /** The client metadata document to serve (as `application/json`) at [clientId]. */
    public fun metadataJson(): String = buildJsonObject {
        put("client_id", clientId)
        put("application_type", "web")
        putJsonArray("grant_types") { add(JsonPrimitive("authorization_code")); add(JsonPrimitive("refresh_token")) }
        putJsonArray("response_types") { add(JsonPrimitive("code")) }
        putJsonArray("redirect_uris") { add(JsonPrimitive(redirectUri)) }
        put("scope", scope)
        put("token_endpoint_auth_method", "none")
        put("dpop_bound_access_tokens", true)
        clientName?.let { put("client_name", it) }
        clientUri?.let { put("client_uri", it) }
    }.toString()
}

/**
 * The atproto OAuth flow for a server-side client:
 *  1. [authorize] resolves what the person typed (a handle, a DID, or their server's https url), finds their
 *     authorization server, pushes the request (PAR + PKCE + DPoP) and returns the url to redirect them to;
 *  2. [callback] takes the query parameters they come back with, checks them, trades the code for tokens and
 *     verifies the account (`sub`) really belongs to that authorization server.
 */
public class AtprotoOAuthClient(
    private val config: ClientConfig,
    private val states: StateStore,
    private val fetch: SafeFetch,
    private val resolver: IdentityResolver = IdentityResolver(fetch),
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    /** Starts a sign-in. Returns the authorization url to send the person to. */
    public suspend fun authorize(input: String, appState: String? = null): String {
        val trimmed = input.trim()
        val (metadata, expected, hint) = if (trimmed.startsWith("https://")) {
            Triple(serverMetadata(trimmed), null, null)
        } else {
            val identity = try {
                resolver.resolveInput(trimmed)
            } catch (e: AtprotoOAuthException) {
                // not a handle anyone answers for: maybe it's a server, like "bsky.social"
                val host = IdentityResolver.normalizeHandle(trimmed) ?: throw e
                return authorize("https://$host", appState)
            }
            Triple(authorizationServerOf(identity.pds), identity.did, identity.handle ?: identity.did)
        }
        val pkce = Pkce.generate()
        val dpop = Dpop.generate()
        val state = randomToken(24)
        val par = metadata.parEndpoint ?: throw AtprotoOAuthException("${metadata.issuer} doesn't take pushed authorization requests")
        val response = postWithNonce(par, dpop) {
            append("client_id", config.clientId)
            append("response_type", "code")
            append("code_challenge", pkce.challenge)
            append("code_challenge_method", "S256")
            append("state", state)
            append("redirect_uri", config.redirectUri)
            append("scope", config.scope)
            hint?.let { append("login_hint", it) }
        }
        val pushed = fetch.json.decodeFromString(ParResponse.serializer(), fetch.read(response).decodeToString())
        states.put(state, PendingAuthorization(metadata.issuer, pkce.verifier, dpop.toJwk(), config.redirectUri, expected, now(), appState))
        return URLBuilder(metadata.authorizationEndpoint).apply {
            parameters.append("client_id", config.clientId)
            parameters.append("request_uri", pushed.requestUri)
        }.buildString()
    }

    /**
     * Finishes a sign-in from the callback's query parameters (`code`, `state`, `iss`, or `error`).
     * Returns the verified session and the `appState` given to [authorize].
     */
    public suspend fun callback(params: Map<String, String>): Pair<OAuthSession, String?> {
        val state = params["state"] ?: throw AtprotoOAuthException("the sign-in came back without its state")
        val pending = states.take(state) ?: throw AtprotoOAuthException("that sign-in expired; try again")
        params["error"]?.let { throw OAuthServerException(it, params["error_description"]) }
        if (params["iss"] != pending.issuer) throw AtprotoOAuthException("the sign-in came back from the wrong server")
        val code = params["code"] ?: throw AtprotoOAuthException("the sign-in came back without a code")

        val metadata = authorizationServer(pending.issuer)
        val dpop = Dpop.fromJwk(pending.dpopKey)
        val tokens = tokenRequest(metadata, dpop) {
            append("grant_type", "authorization_code")
            append("code", code)
            append("redirect_uri", pending.redirectUri)
            append("code_verifier", pending.codeVerifier)
            append("client_id", config.clientId)
        }
        val sub = tokens.sub ?: throw AtprotoOAuthException("the server didn't say who signed in")
        if (pending.expectedDid != null && sub != pending.expectedDid) throw AtprotoOAuthException("a different account signed in than the one asked for")
        val identity = resolver.resolve(sub)
        if (authorizationServerOf(identity.pds).issuer != pending.issuer) {
            throw AtprotoOAuthException("$sub isn't hosted by ${pending.issuer}")
        }
        return session(identity, pending.issuer, tokens, pending.dpopKey) to pending.appState
    }

    /** New tokens for [session] from its refresh token. The account is checked again. */
    public suspend fun refresh(session: OAuthSession): OAuthSession {
        val refresh = session.refreshToken ?: throw AtprotoOAuthException("this session can't be refreshed")
        val metadata = authorizationServer(session.issuer)
        val tokens = tokenRequest(metadata, Dpop.fromJwk(session.dpopKey)) {
            append("grant_type", "refresh_token")
            append("refresh_token", refresh)
            append("client_id", config.clientId)
        }
        if (tokens.sub != session.did) throw AtprotoOAuthException("the refreshed tokens are for someone else")
        return session(resolver.resolve(session.did), session.issuer, tokens, session.dpopKey)
    }

    /** Revokes [session]'s tokens, best effort (for when you only needed to know who signed in). */
    public suspend fun revoke(session: OAuthSession) {
        runCatching {
            val endpoint = authorizationServer(session.issuer).revocationEndpoint ?: return
            val dpop = Dpop.fromJwk(session.dpopKey)
            listOfNotNull(session.refreshToken, session.accessToken).forEach { token ->
                runCatching { postWithNonce(endpoint, dpop) { append("token", token); append("client_id", config.clientId) } }
            }
        }
    }

    private fun session(identity: ResolvedIdentity, issuer: String, tokens: TokenResponse, key: String) = OAuthSession(
        did = identity.did, handle = identity.handle, pds = identity.pds, issuer = issuer, scope = tokens.scope,
        accessToken = tokens.accessToken, refreshToken = tokens.refreshToken,
        expiresAt = tokens.expiresIn?.let { now() + it }, dpopKey = key,
    )

    private suspend fun tokenRequest(metadata: AuthorizationServerMetadata, dpop: Dpop, form: io.ktor.http.ParametersBuilder.() -> Unit): TokenResponse {
        val response = postWithNonce(metadata.tokenEndpoint, dpop, form)
        val tokens = fetch.json.decodeFromString(TokenResponse.serializer(), fetch.read(response).decodeToString())
        if (!tokens.tokenType.equals("DPoP", ignoreCase = true)) throw AtprotoOAuthException("the server didn't bind its tokens to DPoP")
        if ("atproto" !in tokens.scope.split(' ')) throw AtprotoOAuthException("the server didn't grant the atproto scope")
        if (tokens.sub?.let(IdentityResolver::isDid) == false) throw AtprotoOAuthException("the server named an invalid account")
        return tokens
    }

    /** POSTs a form with a DPoP proof; if the server asks for a (new) nonce, retries once with it. */
    private suspend fun postWithNonce(url: String, dpop: Dpop, form: io.ktor.http.ParametersBuilder.() -> Unit): HttpResponse {
        val target = fetch.check(url)
        val origin = Dpop.origin(url)
        suspend fun send() = fetch.http.submitForm(target.toString(), parameters(form)) {
            header("DPoP", dpop.proof("POST", url))
        }.also { r -> r.headers["DPoP-Nonce"]?.let { Dpop.nonces[origin] = it } }

        var response = send()
        if (response.status == HttpStatusCode.BadRequest || response.status == HttpStatusCode.Unauthorized) {
            val error = errorOf(response)
            if (error?.first == "use_dpop_nonce" && response.headers["DPoP-Nonce"] != null) response = send()
            else throw error?.let { OAuthServerException(it.first, it.second) } ?: AtprotoOAuthException("${Url(url).host} refused the request (${response.status.value})")
        }
        if (response.status.value !in 200..299) {
            throw errorOf(response)?.let { OAuthServerException(it.first, it.second) }
                ?: AtprotoOAuthException("${Url(url).host} refused the request (${response.status.value})")
        }
        return response
    }

    private suspend fun errorOf(response: HttpResponse): Pair<String, String?>? {
        val body = runCatching { fetch.json.parseToJsonElement(fetch.read(response).decodeToString()) as? JsonObject }.getOrNull() ?: return null
        val error = (body["error"] as? JsonPrimitive)?.contentOrNull ?: return null
        return error to (body["error_description"] as? JsonPrimitive)?.contentOrNull
    }

    /** A PDS → its authorization server (via `/.well-known/oauth-protected-resource`). */
    private suspend fun authorizationServerOf(pds: String): AuthorizationServerMetadata {
        val resource = fetch.getJson("${pds.trimEnd('/')}/.well-known/oauth-protected-resource")
            ?.let { fetch.json.decodeFromJsonElement(ProtectedResourceMetadata.serializer(), it) }
            ?: throw AtprotoOAuthException("$pds doesn't support oauth")
        val issuer = resource.authorizationServers.singleOrNull() ?: throw AtprotoOAuthException("$pds names no single authorization server")
        return authorizationServer(issuer)
    }

    /** A url someone typed for their server: a PDS, or an authorization server (an entryway like bsky.social). */
    private suspend fun serverMetadata(url: String): AuthorizationServerMetadata =
        runCatching { authorizationServerOf(url) }.getOrElse { authorizationServer(url.trimEnd('/')) }

    /** Fetches and checks an authorization server's metadata. */
    private suspend fun authorizationServer(issuer: String): AuthorizationServerMetadata {
        val raw = fetch.getJson("$issuer/.well-known/oauth-authorization-server") ?: throw AtprotoOAuthException("$issuer isn't an authorization server")
        val m = fetch.json.decodeFromJsonElement(AuthorizationServerMetadata.serializer(), raw)
        when {
            m.issuer != issuer -> throw AtprotoOAuthException("$issuer's metadata names a different issuer")
            m.parEndpoint == null -> throw AtprotoOAuthException("$issuer doesn't take pushed authorization requests")
            "ES256" !in m.dpopAlgs -> throw AtprotoOAuthException("$issuer doesn't support ES256 DPoP")
            m.scopesSupported.isNotEmpty() && "atproto" !in m.scopesSupported -> throw AtprotoOAuthException("$issuer doesn't support atproto")
            !config.isLoopback && !m.clientIdMetadataDocumentSupported -> throw AtprotoOAuthException("$issuer doesn't support client metadata documents")
            "S256" !in m.codeChallengeMethods -> throw AtprotoOAuthException("$issuer doesn't support S256 PKCE")
            "none" !in m.tokenAuthMethods -> throw AtprotoOAuthException("$issuer doesn't accept public clients")
            !m.issParameterSupported -> throw AtprotoOAuthException("$issuer doesn't send iss in its responses")
        }
        return m
    }
}
