package cafe.kasey.atvole

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.time.Duration
import java.time.Instant

/**
 * Sign-in with atproto, for a server that only needs to know who someone is.
 *
 * It runs the whole oauth flow server-side as a public client: resolves the handle, pushes the authorization request
 * (PAR) with PKCE and DPoP, and on the way back checks state, `iss`, the token, and that the account (`sub`) really is
 * hosted by that authorization server and is the one that was asked for. Then it revokes the tokens and forgets them:
 * what you get is a [SignedIn], never a token. See https://atproto.com/specs/oauth.
 */
public class Atvole(
    override val client: ClientConfig,
    private val fetch: Fetch = SafeFetch(),
    private val pending: PendingStore = InMemoryPendingStore(),
    private val clock: () -> Instant = Instant::now,
    /** How long someone has at their authorization server before the sign-in expires. */
    private val ttl: Duration = Duration.ofMinutes(10),
    plcDirectory: String = "https://plc.directory",
) : SignInFlow {
    private val resolver = Resolver(fetch, plcDirectory)

    override fun start(input: String): SignInStart {
        val raw = input.trim().removePrefix("@")
        if (raw.isEmpty()) throw AtvoleException("enter your handle")
        val (server, expected, hint) = when {
            raw.startsWith("https://") -> Triple(resolver.authServerOf(raw.trimEnd('/')), null, null)
            raw.startsWith("did:") -> {
                val did = Did.of(raw)
                Triple(resolver.authServerOf(resolver.resolveDid(did).pds), did, did.value)
            }
            else -> {
                val handle = Handle.of(raw)
                val did = runCatching { resolver.resolveHandle(handle) }.getOrNull()
                if (did != null) {
                    Triple(resolver.authServerOf(resolver.resolveDid(did).pds), did, handle.value)
                } else {
                    // "bsky.social" reads like a handle but is a server: try it as one before giving up
                    val server = runCatching { resolver.authServerOf("https://${handle.value}") }
                        .getOrElse { throw AtvoleException("can't find @${handle.value}") }
                    Triple(server, null, null)
                }
            }
        }
        val state = randomToken(24)
        val pkce = Pkce()
        val dpop = DpopKey()
        val form = buildMap {
            put("client_id", client.clientId)
            put("response_type", "code")
            put("code_challenge", pkce.challenge)
            put("code_challenge_method", "S256")
            put("state", state)
            put("redirect_uri", client.redirectUri)
            put("scope", client.scope)
            hint?.let { put("login_hint", it) }
        }
        val (res, nonce) = post(dpop, null, server.parEndpoint, form)
        if (res.status !in 200..299) throw AtvoleException(errorOf(res, "the authorization server refused to start sign-in"))
        val requestUri = (body(res)["request_uri"] as? JsonPrimitive)?.content
            ?: throw AtvoleException("the authorization server sent no request_uri")
        val now = clock()
        pending.put(
            state,
            PendingSignIn(
                server.issuer, server.authorizationEndpoint, server.tokenEndpoint, server.parEndpoint, server.revocationEndpoint,
                pkce.verifier, dpop.encode(), expected?.value, nonce, now.epochSecond,
            ),
            now.plus(ttl),
        )
        val url = server.authorizationEndpoint + (if ('?' in server.authorizationEndpoint) "&" else "?") +
            formEncode(mapOf("client_id" to client.clientId, "request_uri" to requestUri))
        return SignInStart(state, url)
    }

    override fun finish(params: Map<String, String>, browserState: String?): SignedIn {
        val state = params["state"] ?: throw AtvoleException("sign-in came back without its state")
        val flow = pending.take(state, clock()) ?: throw AtvoleException("that sign-in has expired; try again")
        if (browserState != state) throw AtvoleException("that sign-in was started in another browser")
        params["error"]?.let {
            throw AtvoleException(params["error_description"] ?: if (it == "access_denied") "sign-in was cancelled" else it)
        }
        if (params["iss"] != flow.issuer) throw AtvoleException("sign-in came back from the wrong server")
        val code = params["code"] ?: throw AtvoleException("sign-in came back without a code")

        val dpop = DpopKey.decode(flow.dpopKey)
        val (res, nonce) = post(
            dpop, flow.nonce, flow.tokenEndpoint,
            mapOf(
                "grant_type" to "authorization_code",
                "code" to code,
                "redirect_uri" to client.redirectUri,
                "code_verifier" to flow.verifier,
                "client_id" to client.clientId,
            ),
        )
        if (res.status !in 200..299) throw AtvoleException(errorOf(res, "the authorization server refused the sign-in"))
        val token = body(res)
        revoke(flow, dpop, nonce, token)
        if ((token["token_type"] as? JsonPrimitive)?.content?.equals("DPoP", ignoreCase = true) != true) {
            throw AtvoleException("the authorization server sent an unexpected kind of token")
        }
        val scopes = (token["scope"] as? JsonPrimitive)?.content.orEmpty().split(' ')
        if ("atproto" !in scopes) throw AtvoleException("the authorization server didn't grant the atproto scope")
        val sub = (token["sub"] as? JsonPrimitive)?.content ?: throw AtvoleException("the authorization server didn't say who you are")
        val did = Did.parseOrNull(sub) ?: throw AtvoleException("the authorization server named an unsupported account")
        if (flow.expectedDid != null && did.value != flow.expectedDid) {
            throw AtvoleException("you signed in as a different account than you asked for")
        }

        // the token response only counts if this DID's own PDS sends people to this same authorization server
        val doc = resolver.resolveDid(did)
        if (resolver.authServerOf(doc.pds).issuer != flow.issuer) throw AtvoleException("${did.value} doesn't use that authorization server")
        val handle = resolver.verifiedHandle(doc)
            ?: throw AtvoleException("your handle doesn't point back at your account; fix it and try again")
        return SignedIn(did, handle, doc.pds) { profileOf(doc) }
    }

    /** Name, bio and picture from the account's `app.bsky.actor.profile/self` record on its PDS. */
    private fun profileOf(doc: DidDocument): Profile? {
        val query = formEncode(mapOf("repo" to doc.did.value, "collection" to "app.bsky.actor.profile", "rkey" to "self"))
        val res = fetch.get("${doc.pds}/xrpc/com.atproto.repo.getRecord?$query")
        if (res.status != 200) return null
        val value = body(res)["value"] as? JsonObject ?: return null
        val cid = ((value["avatar"] as? JsonObject)?.get("ref") as? JsonObject)?.get("\$link")?.let { (it as? JsonPrimitive)?.content }
        val avatar = cid?.let {
            fetch.get("${doc.pds}/xrpc/com.atproto.sync.getBlob?" + formEncode(mapOf("did" to doc.did.value, "cid" to it)))
                .takeIf { r -> r.status == 200 }?.body
        }
        return Profile((value["displayName"] as? JsonPrimitive)?.content, (value["description"] as? JsonPrimitive)?.content, avatar)
    }

    /** Only who someone is was wanted: hand the token straight back (best effort). */
    private fun revoke(flow: PendingSignIn, dpop: DpopKey, nonce: String?, token: JsonObject) {
        val endpoint = flow.revocationEndpoint ?: return
        val access = (token["access_token"] as? JsonPrimitive)?.content ?: return
        runCatching { post(dpop, nonce, endpoint, mapOf("token" to access, "client_id" to client.clientId)) }
    }

    /** POSTs with a DPoP proof, retrying once when the server asks for a (new) nonce. Returns the latest nonce too. */
    private fun post(dpop: DpopKey, startNonce: String?, url: String, form: Map<String, String>): Pair<Response, String?> {
        var nonce = startNonce
        fun send() = fetch.postForm(url, form, mapOf("DPoP" to dpop.proof("POST", url, nonce, clock().epochSecond)))
            .also { r -> r.header("DPoP-Nonce")?.let { nonce = it } }
        var res = send()
        val error = runCatching { (body(res)["error"] as? JsonPrimitive)?.content }.getOrNull()
        if (res.status in 400..401 && error == "use_dpop_nonce") res = send()
        return res to nonce
    }

    private fun body(res: Response): JsonObject =
        runCatching { json.parseToJsonElement(res.text).jsonObject }.getOrElse { throw AtvoleException("unreadable answer from the authorization server") }

    private fun errorOf(res: Response, fallback: String): String =
        runCatching { body(res) }.getOrNull()?.let { (it["error_description"] as? JsonPrimitive)?.content } ?: fallback
}
