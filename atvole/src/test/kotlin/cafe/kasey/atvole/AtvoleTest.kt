package cafe.kasey.atvole

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.math.BigInteger
import java.net.URI
import java.net.URLDecoder
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A pretend atproto network: one handle, its DID document on plc.directory, a PDS and an authorization server that
 * checks DPoP proofs (signature, method, url, nonce) and PKCE the way a real one would.
 */
private class FakeAtproto : Fetch {
    val did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
    var handle = "kasey.bsky.social"
    var claimedHandle = "kasey.bsky.social"
    var pds = "https://pds.example"
    val issuer = "https://auth.example"
    var subject = did
    var issInCallback = issuer
    val nonce = "n-1"
    var tokenType = "DPoP"
    var revoked = 0
    private val requests = HashMap<String, Map<String, String>>()
    private val codes = HashMap<String, Map<String, String>>()

    override fun dnsTxt(name: String) = if (name == "_atproto.$handle") listOf("did=$did") else emptyList()

    override fun get(url: String, headers: Map<String, String>): Response = when (url) {
        "https://plc.directory/$did" -> ok(
            """{"id":"$did","alsoKnownAs":["at://$claimedHandle"],
               "service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"$pds"}]}""",
        )
        "$pds/.well-known/oauth-protected-resource" -> ok("""{"resource":"$pds","authorization_servers":["$issuer"]}""")
        "https://bsky.example/.well-known/oauth-protected-resource" -> Response(404, emptyMap(), ByteArray(0))
        "https://bsky.example/.well-known/oauth-authorization-server" -> ok(metadata("https://bsky.example"))
        "$issuer/.well-known/oauth-authorization-server" -> ok(metadata(issuer))
        else -> if (url.startsWith("$pds/xrpc/com.atproto.repo.getRecord")) {
            ok("""{"value":{"displayName":"kasey","description":"makes things"}}""")
        } else {
            Response(404, emptyMap(), ByteArray(0))
        }
    }

    private fun metadata(iss: String) = """{"issuer":"$iss","authorization_endpoint":"$iss/authorize","token_endpoint":"$iss/token",
        "pushed_authorization_request_endpoint":"$iss/par","revocation_endpoint":"$iss/revoke","scopes_supported":["atproto"],
        "dpop_signing_alg_values_supported":["ES256"],"code_challenge_methods_supported":["S256"],
        "token_endpoint_auth_methods_supported":["none","private_key_jwt"],"client_id_metadata_document_supported":true,
        "authorization_response_iss_parameter_supported":true}"""

    override fun postForm(url: String, form: Map<String, String>, headers: Map<String, String>): Response {
        val proof = verifyDpop(headers["DPoP"] ?: return error(400, "invalid_dpop_proof"), url)
        if (proof["nonce"]?.jsonPrimitive?.content != nonce) return Response(400, mapOf("dpop-nonce" to nonce), """{"error":"use_dpop_nonce"}""".toByteArray())
        return when (url.removePrefix(issuer).removePrefix("https://bsky.example")) {
            "/par" -> {
                val uri = "urn:request:${requests.size}"
                requests[uri] = form
                Response(201, mapOf("dpop-nonce" to nonce), """{"request_uri":"$uri","expires_in":60}""".toByteArray())
            }
            "/token" -> {
                val request = codes.remove(form["code"]) ?: return error(400, "invalid_grant")
                val challenge = base64Url(MessageDigest.getInstance("SHA-256").digest(form.getValue("code_verifier").toByteArray()))
                if (challenge != request["code_challenge"] || form["redirect_uri"] != request["redirect_uri"]) return error(400, "invalid_grant")
                ok("""{"access_token":"at","token_type":"$tokenType","scope":"atproto","sub":"$subject","expires_in":60}""")
            }
            "/revoke" -> { revoked++; ok("{}") }
            else -> error(404, "not_found")
        }
    }

    /** What the person's browser does at the authorization server: approve, and come back to the callback. */
    fun approve(authorizeUrl: String): Map<String, String> {
        val query = URI(authorizeUrl).rawQuery.split('&').associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8) }
        val request = requests.getValue(query.getValue("request_uri"))
        val code = "code-${codes.size}"
        codes[code] = request
        return mapOf("code" to code, "state" to request.getValue("state"), "iss" to issInCallback)
    }

    fun parOf(authorizeUrl: String): Map<String, String> {
        val query = URI(authorizeUrl).rawQuery.split('&').associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8) }
        return requests.getValue(query.getValue("request_uri"))
    }

    private fun verifyDpop(jwt: String, url: String): JsonObject {
        val (h, c, s) = jwt.split('.')
        val dec = Base64.getUrlDecoder()
        val header = Json.parseToJsonElement(String(dec.decode(h))).jsonObject
        val claims = Json.parseToJsonElement(String(dec.decode(c))).jsonObject
        check(header["typ"]!!.jsonPrimitive.content == "dpop+jwt" && header["alg"]!!.jsonPrimitive.content == "ES256")
        check(claims["htm"]!!.jsonPrimitive.content == "POST" && claims["htu"]!!.jsonPrimitive.content == url)
        val jwk = header["jwk"]!!.jsonObject
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
        fun coord(name: String) = BigInteger(1, dec.decode(jwk[name]!!.jsonPrimitive.content))
        val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(coord("x"), coord("y")), params))
        val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(key)
            update("$h.$c".toByteArray())
            verify(dec.decode(s))
        }
        check(ok) { "bad DPoP signature" }
        return claims
    }

    private fun ok(body: String) = Response(200, emptyMap(), body.toByteArray())
    private fun error(status: Int, code: String) = Response(status, emptyMap(), """{"error":"$code"}""".toByteArray())
}

class AtvoleTest {
    private val world = FakeAtproto()
    private var now = Instant.parse("2026-11-28T12:00:00Z")
    private val client = ClientConfig.of("https://lerot.kasey.cafe", clientName = "lerot", callbackPath = "/api/auth/atproto/callback", metadataPath = "/api/auth/atproto/client-metadata.json")
    private val signIn = Atvole(client, world, clock = { now })

    private fun roundTrip(input: String = "@Kasey.bsky.social"): SignedIn {
        val (state, url) = signIn.start(input).let { it.state to it.redirectUrl }
        return signIn.finish(world.approve(url), state)
    }

    @Test
    fun `a handle signs in as its DID, through PAR, PKCE and DPoP with a nonce`() {
        val (state, url) = signIn.start("@Kasey.bsky.social").let { it.state to it.redirectUrl }
        assertTrue(url.startsWith("https://auth.example/authorize?client_id=https%3A%2F%2Flerot.kasey.cafe%2Fapi%2Fauth%2Fatproto%2Fclient-metadata.json&request_uri="))
        val par = world.parOf(url)
        assertEquals("kasey.bsky.social", par["login_hint"])
        assertEquals("atproto", par["scope"])
        assertEquals("S256", par["code_challenge_method"])
        assertEquals(state, par["state"])

        val who = signIn.finish(world.approve(url), state)
        assertEquals(Did.of(world.did), who.did)
        assertEquals(Handle.of("kasey.bsky.social"), who.handle)
        assertEquals("https://pds.example", who.pds)
        assertEquals("makes things", who.profile()!!.description)
        assertEquals(1, world.revoked, "the tokens are given back straight away")
    }

    @Test
    fun `a server address such as bsky social signs in whoever the person is there`() {
        val (state, url) = signIn.start("bsky.example").let { it.state to it.redirectUrl }
        assertNull(world.parOf(url)["login_hint"])
        assertTrue(url.startsWith("https://bsky.example/authorize?"))
        world.issInCallback = "https://bsky.example"
        // the DID's own PDS sends people to auth.example, not bsky.example: a mix-up, refused
        assertFailsWith<AtvoleException> { signIn.finish(world.approve(url), state) }
    }

    @Test
    fun `the callback must come from the same server, the same browser, once, in time`() {
        val (state, url) = signIn.start("kasey.bsky.social").let { it.state to it.redirectUrl }
        world.issInCallback = "https://evil.example"
        assertFailsWith<AtvoleException> { signIn.finish(world.approve(url), state) }

        world.issInCallback = world.issuer
        val (state2, url2) = signIn.start("kasey.bsky.social").let { it.state to it.redirectUrl }
        val back = world.approve(url2)
        assertFailsWith<AtvoleException> { signIn.finish(back, "another browser's state") }
        assertFailsWith<AtvoleException>("a state works once") { signIn.finish(back, state2) }

        val (state3, url3) = signIn.start("kasey.bsky.social").let { it.state to it.redirectUrl }
        now = now.plus(Duration.ofMinutes(11))
        assertFailsWith<AtvoleException> { signIn.finish(world.approve(url3), state3) }
    }

    @Test
    fun `signing in as someone other than the handle asked for is refused`() {
        world.subject = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
        assertFailsWith<AtvoleException> { roundTrip() }
    }

    @Test
    fun `a handle the DID document doesn't claim back is refused`() {
        world.claimedHandle = "someone.else"
        assertFailsWith<AtvoleException> { roundTrip() }
    }

    @Test
    fun `only DPoP-bound tokens are accepted`() {
        world.tokenType = "Bearer"
        assertFailsWith<AtvoleException> { roundTrip() }
    }

    @Test
    fun `client metadata for a public address, loopback client for 127 0 0 1`() {
        val meta = Json.parseToJsonElement(client.metadataJson!!).jsonObject
        assertEquals("https://lerot.kasey.cafe/api/auth/atproto/client-metadata.json", meta["client_id"]!!.jsonPrimitive.content)
        assertEquals("none", meta["token_endpoint_auth_method"]!!.jsonPrimitive.content)
        assertEquals("https://lerot.kasey.cafe/api/auth/atproto/callback", client.redirectUri)

        val local = ClientConfig.of("http://localhost:7090", callbackPath = "/api/auth/atproto/callback")
        assertNull(local.metadataJson)
        assertEquals("http://127.0.0.1:7090/api/auth/atproto/callback", local.redirectUri)
        assertEquals("http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%2Fapi%2Fauth%2Fatproto%2Fcallback&scope=atproto", local.clientId)
        assertFailsWith<IllegalArgumentException> { ClientConfig.of("http://lerot.example") }
        assertFailsWith<IllegalArgumentException> { ClientConfig.of("https://lerot.example/app") }
    }

    @Test
    fun `addresses a stranger picks must be public https`() {
        val fetch = SafeFetch()
        assertFailsWith<AtvoleException> { fetch.get("http://example.com/") }
        assertFailsWith<AtvoleException> { fetch.get("https://127.0.0.1/") }
        assertFailsWith<AtvoleException> { fetch.get("https://10.1.2.3/") }
        assertFailsWith<AtvoleException> { fetch.get("https://[::1]/") }
    }

    @Test
    fun `pending sign-ins survive being written out as json, so a database can hold them`() {
        val table = HashMap<String, Pair<String, Instant>>()
        val store = object : PendingStore {
            override fun put(state: String, pending: PendingSignIn, expires: Instant) { table[state] = pending.toJson() to expires }
            override fun take(state: String, now: Instant) = table.remove(state)?.takeIf { !it.second.isBefore(now) }?.let { PendingSignIn.fromJson(it.first) }
        }
        val flow = Atvole(client, world, store, clock = { now })
        val start = flow.start("kasey.bsky.social")
        assertEquals(1, table.size)
        // a different process (another Atvole) can finish it
        val other = Atvole(client, world, store, clock = { now })
        assertEquals(Did.of(world.did), other.finish(world.approve(start.redirectUrl), start.state).did)
    }

    @Test
    fun `an empty or nonsense input says so`() {
        assertEquals("enter your handle", assertFailsWith<AtvoleException> { signIn.start("  @ ") }.message)
        assertFailsWith<AtvoleException> { signIn.start("not a handle!") }
        assertFailsWith<AtvoleException> { signIn.start("did:key:zabc") }
    }
}
