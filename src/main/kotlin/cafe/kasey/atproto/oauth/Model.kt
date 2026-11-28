package cafe.kasey.atproto.oauth

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Anything that stops a sign-in. [message] is safe to show to the person signing in. */
public open class AtprotoOAuthException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The authorization server sent back an OAuth error (`error`, `error_description`). */
public class OAuthServerException(public val error: String, public val description: String?) :
    AtprotoOAuthException(description?.let { "$error: $it" } ?: error)

/** The resolved home of an account: its DID, handle (if verified both ways) and PDS. */
public data class ResolvedIdentity(
    val did: String,
    /** Null when the DID document claims no handle, or the claimed handle doesn't point back to this DID. */
    val handle: String?,
    val pds: String,
)

/** RFC 8414 metadata, with the fields atproto relies on. */
@Serializable
public data class AuthorizationServerMetadata(
    val issuer: String,
    @SerialName("authorization_endpoint") val authorizationEndpoint: String,
    @SerialName("token_endpoint") val tokenEndpoint: String,
    @SerialName("pushed_authorization_request_endpoint") val parEndpoint: String? = null,
    @SerialName("require_pushed_authorization_requests") val requirePar: Boolean = false,
    @SerialName("revocation_endpoint") val revocationEndpoint: String? = null,
    @SerialName("scopes_supported") val scopesSupported: List<String> = emptyList(),
    @SerialName("dpop_signing_alg_values_supported") val dpopAlgs: List<String> = emptyList(),
    @SerialName("authorization_response_iss_parameter_supported") val issParameterSupported: Boolean = false,
    @SerialName("client_id_metadata_document_supported") val clientIdMetadataDocumentSupported: Boolean = false,
    @SerialName("token_endpoint_auth_methods_supported") val tokenAuthMethods: List<String> = emptyList(),
    @SerialName("code_challenge_methods_supported") val codeChallengeMethods: List<String> = emptyList(),
)

@Serializable
internal data class ProtectedResourceMetadata(
    val resource: String? = null,
    @SerialName("authorization_servers") val authorizationServers: List<String> = emptyList(),
)

@Serializable
internal data class TokenResponse(
    @SerialName("access_token") val accessToken: String,
    @SerialName("token_type") val tokenType: String,
    val sub: String? = null,
    val scope: String = "",
    @SerialName("expires_in") val expiresIn: Long? = null,
    @SerialName("refresh_token") val refreshToken: String? = null,
)

@Serializable
internal data class ParResponse(
    @SerialName("request_uri") val requestUri: String,
    @SerialName("expires_in") val expiresIn: Long? = null,
)

/**
 * A finished sign-in. [did] is checked: its authorization server is the one that issued the tokens, and when the
 * sign-in started from a handle it is that handle's DID. Keep it (tokens and [dpopKey] included) only if you need
 * to call the PDS or refresh; for "who is this?" alone, the [did] is enough.
 */
@Serializable
public data class OAuthSession(
    val did: String,
    val handle: String?,
    val pds: String,
    val issuer: String,
    val scope: String,
    val accessToken: String,
    val refreshToken: String?,
    /** Epoch seconds, or null when the server didn't say. */
    val expiresAt: Long?,
    /** The private DPoP key bound to these tokens, as a JWK JSON string. Secret. */
    val dpopKey: String,
)

/** What [AtprotoOAuthClient.authorize] keeps between the redirect out and the callback, keyed by `state`. */
@Serializable
public data class PendingAuthorization(
    val issuer: String,
    val codeVerifier: String,
    val dpopKey: String,
    val redirectUri: String,
    /** The DID the person asked to sign in as (from their handle), or null when they started from a server. */
    val expectedDid: String?,
    val createdAt: Long,
    /** The app's own data to carry through the redirect (e.g. where to go afterwards). */
    val appState: String? = null,
)

/** Where pending authorizations wait for their callback. Must survive between two requests (and server instances). */
public interface StateStore {
    public suspend fun put(state: String, value: PendingAuthorization)

    /** Returns and removes the value: each state can be used once. */
    public suspend fun take(state: String): PendingAuthorization?
}

/** For a single server process. Entries older than [ttlSeconds] are dropped. */
public class InMemoryStateStore(private val ttlSeconds: Long = 600, private val now: () -> Long = { System.currentTimeMillis() / 1000 }) :
    StateStore {
    private val entries = HashMap<String, PendingAuthorization>()

    override suspend fun put(state: String, value: PendingAuthorization): Unit = synchronized(entries) {
        entries.values.removeIf { now() - it.createdAt > ttlSeconds }
        entries[state] = value
    }

    override suspend fun take(state: String): PendingAuthorization? = synchronized(entries) {
        entries.remove(state)?.takeIf { now() - it.createdAt <= ttlSeconds }
    }
}
