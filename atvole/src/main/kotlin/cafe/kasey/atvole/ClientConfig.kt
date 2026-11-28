package cafe.kasey.atvole

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.net.URI
import java.net.URLEncoder

/**
 * Who your app is to atproto authorization servers, worked out from where people open it.
 *
 * - An `https://` [publicUrl] makes your app a web client whose id is the url of its client metadata document,
 *   which you serve at [metadataPath] ([metadataJson], as `application/json`, status 200, no redirect).
 * - `http://127.0.0.1:<port>` (or `localhost`) uses atproto's loopback development client: no document needed.
 *   People must then open your app at 127.0.0.1, where the callback lands.
 *
 * Paths are absolute, from the root of [publicUrl].
 */
public class ClientConfig private constructor(
    public val clientId: String,
    public val redirectUri: String,
    public val scope: String,
    /** The client metadata document, or null for the loopback client. */
    public val metadataJson: String?,
    public val startPath: String,
    public val callbackPath: String,
    public val metadataPath: String,
) {
    public val isLoopback: Boolean get() = metadataJson == null

    public companion object {
        public fun of(
            publicUrl: String,
            clientName: String? = null,
            startPath: String = "/atvole/start",
            callbackPath: String = "/atvole/callback",
            metadataPath: String = "/atvole/client-metadata.json",
            scope: String = "atproto",
        ): ClientConfig {
            require(listOf(startPath, callbackPath, metadataPath).all { it.startsWith("/") }) { "paths start with /" }
            require("atproto" in scope.split(' ')) { "the scope must include atproto" }
            val base = publicUrl.trim().trimEnd('/')
            val uri = runCatching { URI(base) }.getOrNull()
            val host = requireNotNull(uri?.host) { "not a url: $publicUrl" }
            require(uri.path.isNullOrEmpty()) { "the public url is an origin, without a path: $publicUrl" }
            if (uri.scheme == "http" && host in setOf("127.0.0.1", "localhost", "[::1]")) {
                val loopback = if (host == "localhost") "127.0.0.1" else host
                val port = if (uri.port > 0) ":${uri.port}" else ""
                // declared without the port, so servers accept whichever port the request carries
                val declared = URLEncoder.encode("http://$loopback$callbackPath", Charsets.UTF_8)
                val id = "http://localhost?redirect_uri=$declared&scope=${URLEncoder.encode(scope, Charsets.UTF_8)}"
                return ClientConfig(id, "http://$loopback$port$callbackPath", scope, null, startPath, callbackPath, metadataPath)
            }
            require(uri.scheme == "https") { "the public url must be https, or http://127.0.0.1:<port> for local development" }
            val id = base + metadataPath
            val redirect = base + callbackPath
            val metadata = buildJsonObject {
                put("client_id", id)
                clientName?.let { put("client_name", it) }
                put("client_uri", base)
                put("application_type", "web")
                // sign-in only: nothing is refreshed, so only the code grant is asked for
                putJsonArray("grant_types") { add(JsonPrimitive("authorization_code")) }
                putJsonArray("response_types") { add(JsonPrimitive("code")) }
                putJsonArray("redirect_uris") { add(JsonPrimitive(redirect)) }
                put("scope", scope)
                // must be explicit: servers read a missing value as client_secret_basic
                put("token_endpoint_auth_method", "none")
                put("dpop_bound_access_tokens", true)
            }.toString()
            return ClientConfig(id, redirect, scope, metadata, startPath, callbackPath, metadataPath)
        }
    }
}
