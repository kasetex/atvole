package cafe.kasey.atproto.oauth

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.ktor.http.Url
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

internal val b64url: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
private val random = SecureRandom()

internal fun randomToken(bytes: Int = 32): String = b64url.encodeToString(ByteArray(bytes).also(random::nextBytes))

internal fun sha256b64(text: String): String = b64url.encodeToString(MessageDigest.getInstance("SHA-256").digest(text.toByteArray()))

/** PKCE (RFC 7636) with S256, the only method atproto allows. */
public class Pkce private constructor(public val verifier: String) {
    public val challenge: String get() = sha256b64(verifier)

    public companion object {
        public fun generate(): Pkce = Pkce(randomToken(32))
    }
}

/**
 * DPoP proofs (RFC 9449) with ES256, the algorithm every atproto server supports. Each authorization gets its own
 * key. Servers hand out nonces in a `DPoP-Nonce` header; [nonces] remembers the latest per origin.
 */
public class Dpop(public val key: ECKey) {
    public companion object {
        public fun generate(): Dpop = Dpop(ECKeyGenerator(Curve.P_256).keyID(UUID.randomUUID().toString()).generate())
        public fun fromJwk(json: String): Dpop = Dpop(ECKey.parse(json))

        /** The latest nonce seen per origin (scheme://host:port), shared by every key. */
        internal val nonces = ConcurrentHashMap<String, String>()

        internal fun origin(url: String): String = Url(url).let { "${it.protocol.name}://${it.host}:${it.port}" }
    }

    public fun toJwk(): String = key.toJSONString()

    /**
     * A proof for one request: [method] and [url] (query and fragment are dropped, as the spec requires),
     * the server's [nonce] if it gave one, and for resource requests the [accessToken] it is bound to.
     */
    public fun proof(method: String, url: String, nonce: String? = nonces[origin(url)], accessToken: String? = null): String {
        val htu = url.substringBefore('#').substringBefore('?')
        val claims = JWTClaimsSet.Builder()
            .jwtID(randomToken(16))
            .claim("htm", method.uppercase())
            .claim("htu", htu)
            .issueTime(Date())
            .apply { nonce?.let { claim("nonce", it) } }
            .apply { accessToken?.let { claim("ath", sha256b64(it)) } }
            .build()
        val header = JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK()).build()
        return SignedJWT(header, claims).apply { sign(ECDSASigner(key)) }.serialize()
    }
}
