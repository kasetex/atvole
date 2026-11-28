package cafe.kasey.atvole

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal val json = Json { ignoreUnknownKeys = true }

/** What a DID document says: where the account's data lives, and the handle it claims (not yet checked). */
internal data class DidDocument(val did: Did, val pds: String, val handle: Handle?)

/** An authorization server's metadata, the parts sign-in uses. */
internal data class AuthServer(
    val issuer: String,
    val authorizationEndpoint: String,
    val tokenEndpoint: String,
    val parEndpoint: String,
    val revocationEndpoint: String? = null,
)

/** Handle → DID → DID document → PDS → authorization server, as https://atproto.com/specs/oauth describes. */
internal class Resolver(private val fetch: Fetch, private val plcDirectory: String = "https://plc.directory") {
    /** A handle's DID, from DNS (`_atproto.<handle>` TXT `did=…`) or else https (`/.well-known/atproto-did`). */
    fun resolveHandle(handle: Handle): Did {
        val fromDns = fetch.dnsTxt("_atproto.${handle.value}").filter { it.startsWith("did=") }.map { it.removePrefix("did=") }
        fromDns.singleOrNull()?.let { return parseDid(it) }
        val res = runCatching { fetch.get("https://${handle.value}/.well-known/atproto-did") }.getOrNull()
        val text = res?.takeIf { it.status == 200 }?.text?.trim()?.lines()?.firstOrNull()?.trim()
        return text?.let { runCatching { Did.of(it) }.getOrNull() } ?: throw AtvoleException("can't find @${handle.value}")
    }

    fun resolveDid(did: Did): DidDocument {
        val url = when {
            did.value.startsWith("did:plc:") -> "$plcDirectory/${did.value}"
            else -> {
                val rest = did.value.removePrefix("did:web:")
                if (':' in rest) throw AtvoleException("did:web with a path isn't supported")
                "https://${java.net.URLDecoder.decode(rest, Charsets.UTF_8)}/.well-known/did.json"
            }
        }
        val res = fetch.get(url)
        if (res.status != 200) throw AtvoleException("can't find the DID document for ${did.value}")
        val doc = parse(res.text, "DID document")
        if ((doc["id"] as? JsonPrimitive)?.content != did.value) throw AtvoleException("the DID document for ${did.value} is for someone else")
        val pds = (doc["service"] as? JsonArray).orEmpty().map { it.jsonObject }.firstOrNull {
            val id = (it["id"] as? JsonPrimitive)?.content
            (id == "#atproto_pds" || id == "${did.value}#atproto_pds") &&
                (it["type"] as? JsonPrimitive)?.content == "AtprotoPersonalDataServer"
        }?.get("serviceEndpoint")?.let { (it as? JsonPrimitive)?.content } ?: throw AtvoleException("${did.value} has no PDS")
        val handle = (doc["alsoKnownAs"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.content }
            .firstOrNull { it.startsWith("at://") }?.removePrefix("at://")?.let { runCatching { Handle.of(it) }.getOrNull() }
        return DidDocument(did, pds.trimEnd('/'), handle)
    }

    /** The handle [doc] claims, if it points back at the same DID; null when it doesn't (show the DID instead). */
    fun verifiedHandle(doc: DidDocument): Handle? =
        doc.handle?.takeIf { runCatching { resolveHandle(it) }.getOrNull() == doc.did }

    /**
     * The authorization server a PDS trusts, with its metadata checked. A server with no protected-resource metadata
     * (an entryway such as https://bsky.social) is taken to be the authorization server itself.
     */
    fun authServerOf(pds: String): AuthServer {
        val res = fetch.get("$pds/.well-known/oauth-protected-resource")
        if (res.status == 404) return authServer(pds)
        if (res.status != 200) throw AtvoleException("${java.net.URI(pds).host} answered ${res.status}")
        val resource = parse(res.text, "PDS metadata")
        val issuer = (resource["authorization_servers"] as? JsonArray)?.firstOrNull()?.jsonPrimitive?.content
            ?: throw AtvoleException("$pds names no authorization server")
        return authServer(issuer)
    }

    fun authServer(issuer: String): AuthServer {
        val meta = parse(get("${issuer.trimEnd('/')}/.well-known/oauth-authorization-server"), "authorization server metadata")
        fun str(name: String) = (meta[name] as? JsonPrimitive)?.content
        fun list(name: String) = (meta[name] as? JsonArray)?.map { it.jsonPrimitive.content }.orEmpty()
        if (str("issuer") != issuer) throw AtvoleException("$issuer's metadata names another issuer")
        if ("atproto" !in list("scopes_supported")) throw AtvoleException("$issuer doesn't speak atproto")
        if ("ES256" !in list("dpop_signing_alg_values_supported")) throw AtvoleException("$issuer doesn't accept ES256 DPoP")
        if ("S256" !in list("code_challenge_methods_supported")) throw AtvoleException("$issuer doesn't support PKCE S256")
        if ("none" !in list("token_endpoint_auth_methods_supported")) throw AtvoleException("$issuer doesn't accept public clients")
        for (flag in listOf("client_id_metadata_document_supported", "authorization_response_iss_parameter_supported")) {
            if (meta[flag]?.jsonPrimitive?.content != "true") throw AtvoleException("$issuer doesn't support $flag")
        }
        return AuthServer(
            issuer,
            str("authorization_endpoint") ?: throw AtvoleException("$issuer has no authorization endpoint"),
            str("token_endpoint") ?: throw AtvoleException("$issuer has no token endpoint"),
            str("pushed_authorization_request_endpoint") ?: throw AtvoleException("$issuer has no PAR endpoint"),
            str("revocation_endpoint"),
        )
    }

    private fun get(url: String): String {
        val res = fetch.get(url)
        if (res.status != 200) throw AtvoleException("${java.net.URI(url).host} answered ${res.status}")
        return res.text
    }

    private fun parseDid(raw: String) = Did.of(raw)

    private fun parse(text: String, what: String): JsonObject =
        runCatching { json.parseToJsonElement(text).jsonObject }.getOrElse { throw AtvoleException("unreadable $what") }
}
