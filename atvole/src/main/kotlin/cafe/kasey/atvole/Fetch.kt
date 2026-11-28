package cafe.kasey.atvole

import java.net.InetAddress
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/** An http answer. Header names are lowercase. */
public class Response(public val status: Int, public val headers: Map<String, String>, public val body: ByteArray) {
    public val text: String get() = body.decodeToString()
    public fun header(name: String): String? = headers[name.lowercase()]
}

/** The outside world, as sign-in needs it. [SafeFetch] is the real one; fake it in tests. */
public interface Fetch {
    public fun get(url: String, headers: Map<String, String> = emptyMap()): Response
    public fun postForm(url: String, form: Map<String, String>, headers: Map<String, String> = emptyMap()): Response
    /** The TXT records of a DNS name (none when it has none or can't be looked up). */
    public fun dnsTxt(name: String): List<String>
}

public fun formEncode(form: Map<String, String>): String =
    form.entries.joinToString("&") { (k, v) -> URLEncoder.encode(k, Charsets.UTF_8) + "=" + URLEncoder.encode(v, Charsets.UTF_8) }

/**
 * Real requests, with the care a server needs when a stranger chooses the address (a handle, a did:web, a PDS):
 * https only, public addresses only, no redirects, short timeouts and a size limit.
 */
public class SafeFetch(
    private val timeout: Duration = Duration.ofSeconds(8),
    /** Profile pictures come through here too, hence 1 MB rather than the ~512 kB metadata needs. */
    private val maxBytes: Int = 1_000_000,
    /** Lets plain http and private addresses through: only for tests against a server on your own machine. */
    private val allowPrivate: Boolean = false,
) : Fetch {
    private val client = HttpClient.newBuilder()
        .connectTimeout(timeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    public override fun get(url: String, headers: Map<String, String>): Response =
        send(HttpRequest.newBuilder(check(url)).GET(), headers)

    public override fun postForm(url: String, form: Map<String, String>, headers: Map<String, String>): Response =
        send(
            HttpRequest.newBuilder(check(url)).POST(HttpRequest.BodyPublishers.ofString(formEncode(form)))
                .header("Content-Type", "application/x-www-form-urlencoded"),
            headers,
        )

    public override fun dnsTxt(name: String): List<String> = try {
        val env = java.util.Hashtable<String, String>().apply {
            put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory")
            put("com.sun.jndi.dns.timeout.initial", timeout.toMillis().toString())
            put("com.sun.jndi.dns.timeout.retries", "1")
        }
        val ctx = javax.naming.directory.InitialDirContext(env)
        val attr = ctx.getAttributes("dns:/$name", arrayOf("TXT")).get("TXT")
        (0 until (attr?.size() ?: 0)).map { attr.get(it).toString().trim('"') }
    } catch (e: javax.naming.NamingException) {
        emptyList()
    }

    private fun send(builder: HttpRequest.Builder, headers: Map<String, String>): Response {
        builder.timeout(timeout).header("Accept", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        val res = try {
            client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream())
        } catch (e: java.io.IOException) {
            throw AtvoleException("can't reach ${builder.build().uri().host}")
        }
        val body = res.body().use { it.readNBytes(maxBytes + 1) }
        if (body.size > maxBytes) throw AtvoleException("${res.uri().host} answered with too much")
        val names = res.headers().map().mapNotNull { (k, v) -> v.firstOrNull()?.let { k.lowercase() to it } }.toMap()
        return Response(res.statusCode(), names, body)
    }

    private fun check(url: String): URI {
        val uri = runCatching { URI(url) }.getOrNull() ?: throw AtvoleException("not a url: $url")
        val host = uri.host ?: throw AtvoleException("not a url: $url")
        if (allowPrivate) return uri
        if (uri.scheme != "https") throw AtvoleException("$host must use https")
        val addresses = runCatching { InetAddress.getAllByName(host).toList() }.getOrElse { throw AtvoleException("can't find $host") }
        if (addresses.any { it.isLoopbackAddress || it.isSiteLocalAddress || it.isLinkLocalAddress || it.isAnyLocalAddress || it.isMulticastAddress || isUniqueLocal(it) }) {
            throw AtvoleException("$host is not a public address")
        }
        return uri
    }

    /** IPv6 fc00::/7 and the CGNAT range 100.64.0.0/10, which the JDK doesn't call site-local. */
    private fun isUniqueLocal(a: InetAddress): Boolean {
        val b = a.address
        return (b.size == 16 && (b[0].toInt() and 0xfe) == 0xfc) ||
            (b.size == 4 && b[0].toInt() == 100 && (b[1].toInt() and 0xc0) == 64)
    }
}
