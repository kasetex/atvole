package cafe.kasey.atproto.oauth

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.http.isSuccess
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.net.InetAddress
import java.util.Hashtable
import javax.naming.directory.InitialDirContext

/** Looks up `_atproto.<handle>` TXT records. Swap it out in tests or to use your own DNS. */
public fun interface HandleDns {
    /** The TXT strings at `_atproto.<handle>`, or an empty list. */
    public suspend fun txt(handle: String): List<String>
}

/** The JVM's own DNS (JNDI). */
public object SystemHandleDns : HandleDns {
    override suspend fun txt(handle: String): List<String> = try {
        val env = Hashtable<String, String>().apply {
            put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory")
            put("com.sun.jndi.dns.timeout.initial", "2000")
            put("com.sun.jndi.dns.timeout.retries", "1")
        }
        val attrs = InitialDirContext(env).getAttributes("_atproto.$handle", arrayOf("TXT"))
        val txt = attrs.get("TXT") ?: return emptyList()
        (0 until txt.size()).map { txt.get(it).toString().trim('"') }
    } catch (e: javax.naming.NamingException) {
        emptyList()
    }
}

/**
 * Fetches documents from hosts the person signing in chose, so it is careful: https only (unless [allowHttp]),
 * no private or loopback addresses (unless [allowPrivateHosts]), a size cap, and no redirects followed by callers.
 */
public class SafeFetch(
    internal val http: HttpClient,
    private val allowHttp: Boolean = false,
    private val allowPrivateHosts: Boolean = false,
    private val maxBytes: Int = 256 * 1024,
) {
    internal val json = Json { ignoreUnknownKeys = true }

    internal fun check(url: String): Url {
        val u = try { Url(url) } catch (e: Exception) { throw AtprotoOAuthException("not a url: $url") }
        if (u.protocol.name != "https" && !(allowHttp && u.protocol.name == "http")) throw AtprotoOAuthException("only https urls are allowed: $url")
        if (!allowPrivateHosts) {
            val addresses = try { InetAddress.getAllByName(u.host) } catch (e: Exception) { throw AtprotoOAuthException("can't find ${u.host}") }
            if (addresses.any { it.isLoopbackAddress || it.isSiteLocalAddress || it.isLinkLocalAddress || it.isAnyLocalAddress || it.isMulticastAddress || isUniqueLocal(it) }) {
                throw AtprotoOAuthException("${u.host} is a private address")
            }
        }
        return u
    }

    private fun isUniqueLocal(a: InetAddress) = a.address.size == 16 && (a.address[0].toInt() and 0xfe) == 0xfc

    internal suspend fun read(response: HttpResponse): ByteArray {
        val bytes = response.bodyAsChannel().readRemaining(maxBytes.toLong() + 1).readByteArray()
        if (bytes.size > maxBytes) throw AtprotoOAuthException("response from ${response.call.request.url.host} is too large")
        return bytes
    }

    internal suspend fun getText(url: String, accept: String = "application/json"): String? {
        val response = http.get(check(url)) { header(HttpHeaders.Accept, accept) }
        if (!response.status.isSuccess()) return null
        return read(response).decodeToString()
    }

    internal suspend fun getJson(url: String): JsonObject? =
        getText(url)?.let { runCatching { json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
}

/** Handle → DID → DID document → PDS, and back. */
public class IdentityResolver(
    private val fetch: SafeFetch,
    private val dns: HandleDns = SystemHandleDns,
    private val plcDirectory: String = "https://plc.directory",
) {
    public companion object {
        private val HANDLE = Regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
        private val DID = Regex("^did:(plc:[a-z2-7]{24}|web:[a-zA-Z0-9.%-]+)$")

        /** Lowercases and strips `@`; null if it isn't a syntactically valid handle. */
        public fun normalizeHandle(raw: String): String? =
            raw.trim().removePrefix("@").lowercase().takeIf { it.length <= 253 && HANDLE.matches(it) }

        public fun isDid(raw: String): Boolean = DID.matches(raw)
    }

    /** The DID a handle claims, via DNS TXT first and then `https://<handle>/.well-known/atproto-did`. */
    public suspend fun resolveHandle(handle: String): String? {
        val h = normalizeHandle(handle) ?: return null
        dns.txt(h).mapNotNull { it.removePrefix("did=").takeIf { d -> it.startsWith("did=") && isDid(d) } }.distinct().singleOrNull()?.let { return it }
        return runCatching { fetch.getText("https://$h/.well-known/atproto-did", "text/plain") }.getOrNull()
            ?.lines()?.firstOrNull()?.trim()?.takeIf(::isDid)
    }

    /** The DID document of a `did:plc` or `did:web`. */
    public suspend fun resolveDid(did: String): JsonObject {
        if (!isDid(did)) throw AtprotoOAuthException("unsupported DID: $did")
        val url = if (did.startsWith("did:plc:")) "$plcDirectory/$did" else "https://${did.removePrefix("did:web:").replace("%3A", ":")}/.well-known/did.json"
        val doc = fetch.getJson(url) ?: throw AtprotoOAuthException("can't find the DID document of $did")
        if ((doc["id"] as? JsonPrimitive)?.contentOrNull != did) throw AtprotoOAuthException("the DID document of $did is for someone else")
        return doc
    }

    /** Resolves a DID to its PDS, and its claimed handle if that handle resolves back to the same DID. */
    public suspend fun resolve(did: String): ResolvedIdentity {
        val doc = resolveDid(did)
        val pds = (doc["service"] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }.firstOrNull {
            val id = (it["id"] as? JsonPrimitive)?.contentOrNull ?: ""
            id == "#atproto_pds" || id == "$did#atproto_pds"
        }?.let { (it["serviceEndpoint"] as? JsonPrimitive)?.contentOrNull } ?: throw AtprotoOAuthException("$did has no PDS")
        val claimed = (doc["alsoKnownAs"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            .firstOrNull { it.startsWith("at://") }?.removePrefix("at://")?.let(::normalizeHandle)
        val handle = claimed?.takeIf { resolveHandle(it) == did }
        return ResolvedIdentity(did, handle, pds.trimEnd('/'))
    }

    /** A handle or DID typed by a person → their verified identity. */
    public suspend fun resolveInput(input: String): ResolvedIdentity {
        val trimmed = input.trim()
        if (isDid(trimmed)) return resolve(trimmed)
        val handle = normalizeHandle(trimmed) ?: throw AtprotoOAuthException("that isn't a handle")
        val did = resolveHandle(handle) ?: throw AtprotoOAuthException("can't find @$handle")
        val identity = resolve(did)
        if (identity.handle != handle) throw AtprotoOAuthException("@$handle doesn't match its DID document")
        return identity
    }
}

/** A Ktor client suited to [SafeFetch]: short timeouts and no redirects (each hop would need checking). */
public fun defaultHttpClient(): HttpClient = HttpClient(io.ktor.client.engine.cio.CIO) {
    followRedirects = false
    expectSuccess = false
    install(io.ktor.client.plugins.HttpTimeout) {
        connectTimeoutMillis = 5_000
        requestTimeoutMillis = 10_000
        socketTimeoutMillis = 10_000
    }
    install(io.ktor.client.plugins.UserAgent) { agent = "atproto-oauth-kt" }
}
