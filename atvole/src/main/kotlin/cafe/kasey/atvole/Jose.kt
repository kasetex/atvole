package cafe.kasey.atvole

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

private val random = SecureRandom()
private val b64 = Base64.getUrlEncoder().withoutPadding()

internal fun base64Url(bytes: ByteArray): String = b64.encodeToString(bytes)

/** [n] random bytes, base64url. */
internal fun randomToken(n: Int = 32): String = base64Url(ByteArray(n).also(random::nextBytes))

/** PKCE (RFC 7636), S256 only. */
internal class Pkce(val verifier: String = randomToken(32)) {
    val challenge: String = base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
}

/**
 * A DPoP key (RFC 9449): an ES256 (P-256) key pair made for one sign-in and thrown away with it.
 * Signs the proof JWTs that bind each request to this key.
 */
internal class DpopKey(private val pair: KeyPair = generate()) {
    /** The key pair as text (pkcs8 private + x509 public, base64url), to keep in a [PendingStore]. */
    fun encode(): String = base64Url(pair.private.encoded) + "." + base64Url(pair.public.encoded)

    /** The public key as a JWK. */
    val jwk: JsonObject = (pair.public as ECPublicKey).let { key ->
        buildJsonObject {
            put("kty", "EC")
            put("crv", "P-256")
            put("x", base64Url(unsigned32(key.w.affineX.toByteArray())))
            put("y", base64Url(unsigned32(key.w.affineY.toByteArray())))
        }
    }

    /** A DPoP proof for one request. */
    fun proof(method: String, url: String, nonce: String?, issuedAt: Long): String {
        val header = buildJsonObject {
            put("typ", "dpop+jwt")
            put("alg", "ES256")
            put("jwk", jwk)
        }
        val claims = buildJsonObject {
            put("jti", randomToken(16))
            put("htm", method)
            put("htu", url.substringBefore('?').substringBefore('#'))
            put("iat", issuedAt)
            nonce?.let { put("nonce", it) }
        }
        val input = base64Url(header.toString().toByteArray()) + "." + base64Url(claims.toString().toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(input.toByteArray())
            sign()
        }
        return input + "." + base64Url(derToJose(der))
    }

    companion object {
        fun decode(text: String): DpopKey {
            val (priv, pub) = text.split('.').map { Base64.getUrlDecoder().decode(it) }
            val kf = java.security.KeyFactory.getInstance("EC")
            return DpopKey(KeyPair(kf.generatePublic(java.security.spec.X509EncodedKeySpec(pub)), kf.generatePrivate(java.security.spec.PKCS8EncodedKeySpec(priv))))
        }

        private fun generate(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), random) }.generateKeyPair()

        /** A big-endian coordinate as exactly 32 bytes (BigInteger may add a sign byte or drop leading zeros). */
        internal fun unsigned32(bytes: ByteArray): ByteArray {
            val trimmed = bytes.dropWhile { it == 0.toByte() }.toByteArray()
            require(trimmed.size <= 32)
            return ByteArray(32 - trimmed.size) + trimmed
        }

        /** JWS wants ES256 signatures as r‖s (64 bytes); the JDK gives a DER sequence of two integers. */
        internal fun derToJose(der: ByteArray): ByteArray {
            var i = 2
            if (der[1].toInt() and 0x80 != 0) i += der[1].toInt() and 0x7f
            fun int(): ByteArray {
                require(der[i] == 0x02.toByte())
                val len = der[i + 1].toInt()
                val value = der.copyOfRange(i + 2, i + 2 + len)
                i += 2 + len
                return unsigned32(value)
            }
            return int() + int()
        }
    }
}
