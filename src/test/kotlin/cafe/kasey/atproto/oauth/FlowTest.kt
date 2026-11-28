package cafe.kasey.atproto.oauth

import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.SignedJWT
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A fake network: plc.directory, a PDS at pds.test and its authorization server at auth.test. */
class FakeNetwork {
    val did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
    var handle = "kasey.test"
    var subToReturn = did
    private val challenges = HashMap<String, String>()
    private var codeIssued: String? = null
    private val nonce = "nonce-1"
    val seenProofs = mutableListOf<String>()
    val revoked = mutableListOf<String>()

    private fun json(body: String, status: HttpStatusCode = HttpStatusCode.OK, extra: Map<String, String> = emptyMap()) =
        Triple(status, body, extra)

    private fun checkProof(req: HttpRequestData): Boolean {
        val proof = SignedJWT.parse(req.headers["DPoP"] ?: return false)
        seenProofs += proof.serialize()
        val key = proof.header.jwk as ECKey
        check(proof.verify(ECDSAVerifier(key))) { "bad DPoP signature" }
        check(proof.header.type.type == "dpop+jwt")
        check(proof.jwtClaimsSet.getStringClaim("htm") == "POST")
        check(proof.jwtClaimsSet.getStringClaim("htu") == req.url.toString().substringBefore('?'))
        return proof.jwtClaimsSet.getStringClaim("nonce") == nonce
    }

    private fun form(req: HttpRequestData) =
        String((req.body as OutgoingContent.ByteArrayContent).bytes()).parseUrlEncodedParameters()

    fun handle(req: HttpRequestData): Triple<HttpStatusCode, String, Map<String, String>> {
        val url = req.url
        return when ("${url.host}${url.encodedPath}") {
            "plc.directory/$did" -> json(
                """{"id":"$did","alsoKnownAs":["at://$handle"],"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.test"}]}""",
            )
            "auth.test/oauth/revoke" -> { revoked += form(req)["token"]!!; json("{}") }
            "kasey.test/.well-known/atproto-did" -> Triple(HttpStatusCode.OK, did, emptyMap())
            "pds.test/.well-known/oauth-protected-resource" -> json("""{"resource":"https://pds.test","authorization_servers":["https://auth.test"]}""")
            "auth.test/.well-known/oauth-authorization-server" -> json(
                """{"issuer":"https://auth.test","authorization_endpoint":"https://auth.test/oauth/authorize","token_endpoint":"https://auth.test/oauth/token",
                "pushed_authorization_request_endpoint":"https://auth.test/oauth/par","require_pushed_authorization_requests":true,
                "scopes_supported":["atproto","transition:generic"],"dpop_signing_alg_values_supported":["ES256"],
                "authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true,
                "code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"],
                "revocation_endpoint":"https://auth.test/oauth/revoke"}""",
            )
            "auth.test/oauth/par" -> {
                if (!checkProof(req)) return json("""{"error":"use_dpop_nonce"}""", HttpStatusCode.BadRequest, mapOf("DPoP-Nonce" to nonce))
                val f = form(req)
                check(f["code_challenge_method"] == "S256" && f["response_type"] == "code" && f["scope"] == "atproto")
                challenges[f["state"]!!] = f["code_challenge"]!!
                json("""{"request_uri":"urn:ietf:params:oauth:request_uri:abc","expires_in":60}""", HttpStatusCode.Created)
            }
            "auth.test/oauth/token" -> {
                if (!checkProof(req)) return json("""{"error":"use_dpop_nonce"}""", HttpStatusCode.BadRequest, mapOf("DPoP-Nonce" to nonce))
                val f = form(req)
                val expected = challenges.values.single()
                check(sha256b64(f["code_verifier"]!!) == expected) { "PKCE mismatch" }
                check(f["code"] == codeIssued)
                json("""{"access_token":"at","token_type":"DPoP","sub":"$subToReturn","scope":"atproto","expires_in":3600,"refresh_token":"rt"}""")
            }
            else -> json("""{"error":"not_found"}""", HttpStatusCode.NotFound)
        }
    }

    /** What the authorization server would redirect back with after the person approves. */
    fun approve(state: String): Map<String, String> {
        codeIssued = "code-123"
        return mapOf("code" to codeIssued!!, "state" to state, "iss" to "https://auth.test")
    }

    fun client(): HttpClient = HttpClient(MockEngine { req ->
        val (status, body, extra) = handle(req)
        respond(body, status, headersOf(*(extra + (HttpHeaders.ContentType to "application/json")).map { it.key to listOf(it.value) }.toTypedArray()))
    }) { expectSuccess = false; followRedirects = false }
}

class FlowTest {
    private val net = FakeNetwork()
    private val fetch = SafeFetch(net.client(), allowPrivateHosts = true)
    private val resolver = IdentityResolver(fetch, dns = { emptyList() })
    private val states = InMemoryStateStore()
    private val config = ClientConfig.web("https://app.example/oauth/client-metadata.json", "https://app.example/oauth/callback", clientName = "app")
    private val client = AtprotoOAuthClient(config, states, fetch, resolver)

    private fun stateOf(url: String) = runBlocking {
        // the state lives only in our store; find it the way the server would see it in the PAR body
        val u = Url(url)
        assertEquals("https://auth.test/oauth/authorize", "${u.protocol.name}://${u.host}${u.encodedPath}")
        assertEquals(config.clientId, u.parameters["client_id"])
        assertEquals("urn:ietf:params:oauth:request_uri:abc", u.parameters["request_uri"])
        val proof = SignedJWT.parse(net.seenProofs.last())
        assertTrue(proof.jwtClaimsSet.getStringClaim("htu").endsWith("/oauth/par"))
        states.let { it as InMemoryStateStore }
        val field = InMemoryStateStore::class.java.getDeclaredField("entries").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST") (field.get(states) as Map<String, PendingAuthorization>).keys.single()
    }

    @Test
    fun `a handle signs in end to end, with PAR, PKCE, DPoP nonces and a verified sub`() = runBlocking {
        val url = client.authorize("@Kasey.Test", appState = "/home")
        val (session, appState) = client.callback(net.approve(stateOf(url)))
        assertEquals(net.did, session.did)
        assertEquals("kasey.test", session.handle)
        assertEquals("https://pds.test", session.pds)
        assertEquals("https://auth.test", session.issuer)
        assertEquals("rt", session.refreshToken)
        assertEquals("/home", appState)
    }

    @Test
    fun `starting from the server's url signs in whoever approves`() = runBlocking {
        val url = client.authorize("https://pds.test")
        val (session, _) = client.callback(net.approve(stateOf(url)))
        assertEquals(net.did, session.did)
    }

    @Test
    fun `a bare server name like an entryway is tried as a server`() = runBlocking {
        val url = client.authorize("auth.test")
        val (session, _) = client.callback(net.approve(stateOf(url)))
        assertEquals(net.did, session.did)
    }

    @Test
    fun `revoking throws both tokens away`() = runBlocking {
        val (session, _) = client.callback(net.approve(stateOf(client.authorize("kasey.test"))))
        client.revoke(session)
        assertEquals(listOf("rt", "at"), net.revoked)
    }

    @Test
    fun `a state is used once`() = runBlocking {
        val state = stateOf(client.authorize("kasey.test"))
        val params = net.approve(state)
        client.callback(params)
        assertFailsWith<AtprotoOAuthException> { client.callback(params) }
        Unit
    }

    @Test
    fun `a callback from the wrong issuer is refused`() = runBlocking {
        val state = stateOf(client.authorize("kasey.test"))
        assertFailsWith<AtprotoOAuthException> { client.callback(net.approve(state) + ("iss" to "https://evil.test")) }
        Unit
    }

    @Test
    fun `tokens for a different account than the handle's are refused`() = runBlocking {
        val state = stateOf(client.authorize("kasey.test"))
        net.subToReturn = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
        assertFailsWith<AtprotoOAuthException> { client.callback(net.approve(state)) }
        Unit
    }

    @Test
    fun `an error from the server comes through`() = runBlocking {
        val state = stateOf(client.authorize("kasey.test"))
        val e = assertFailsWith<OAuthServerException> { client.callback(mapOf("state" to state, "error" to "access_denied")) }
        assertEquals("access_denied", e.error)
    }

    @Test
    fun `a handle whose DID document names another handle is not verified`() = runBlocking {
        net.handle = "someone.else"
        assertNull(resolver.resolve(net.did).handle)
        assertFailsWith<AtprotoOAuthException> { client.authorize("kasey.test") }
        Unit
    }

    @Test
    fun `client metadata and the loopback client id`() {
        val meta = config.metadataJson()
        assertTrue(""""token_endpoint_auth_method":"none"""" in meta)
        assertTrue(""""dpop_bound_access_tokens":true""" in meta)
        assertTrue(""""redirect_uris":["https://app.example/oauth/callback"]""" in meta)
        val loop = ClientConfig.loopback("http://127.0.0.1:8080/callback")
        assertEquals("http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback&scope=atproto", loop.clientId)
        assertFailsWith<IllegalArgumentException> { ClientConfig.web("https://a.example/m.json", "https://b.example/cb") }
        assertFailsWith<IllegalArgumentException> { ClientConfig.loopback("http://localhost:8080/cb") }
    }

    @Test
    fun `private hosts are refused by default`() = runBlocking {
        val strict = SafeFetch(net.client())
        assertFailsWith<AtprotoOAuthException> { strict.check("https://127.0.0.1/x") }
        assertFailsWith<AtprotoOAuthException> { strict.check("http://example.com/x") }
        Unit
    }
}
