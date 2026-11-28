package cafe.kasey.atvole.ktor

import cafe.kasey.atvole.AtvoleException
import cafe.kasey.atvole.SignInFlow
import cafe.kasey.atvole.SignedIn
import io.ktor.http.ContentType
import io.ktor.http.Cookie
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.contentType
import io.ktor.server.request.receiveParameters
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject

/** The cookie that ties a sign-in to the browser that started it (against login csrf). */
public const val STATE_COOKIE: String = "atvole_state"

/**
 * The server side of a sign-in page, at the paths in [flow]'s [cafe.kasey.atvole.ClientConfig]. Install it where
 * those paths start (usually `routing { atvole(...) }`):
 *
 * - `GET  metadataPath`: the client metadata document (404 for the loopback client).
 * - `POST startPath` with json `{"handle": "…"}`: answers `{"url": "…"}` for a script to send the browser to, or
 *   `{"error": "…"}` with 400. With a form (`handle=…`) it redirects there itself.
 * - `GET  startPath?handle=…`: redirects there, for a plain link or `<form method="get">`.
 * - `GET  callbackPath`: where the authorization server sends the browser back. Calls [onSignedIn] (start your own
 *   session and respond, e.g. redirect home) or [onFailed] with a message fit to show.
 *
 * [secureCookies] defaults to true for https apps and false for the loopback client.
 */
public fun Route.atvole(
    flow: SignInFlow,
    secureCookies: Boolean = !flow.client.isLoopback,
    onFailed: suspend ApplicationCall.(message: String) -> Unit = { respondText(it, status = HttpStatusCode.BadRequest) },
    onSignedIn: suspend ApplicationCall.(SignedIn) -> Unit,
) {
    val client = flow.client
    fun stateCookie(value: String, maxAge: Int) = Cookie(
        STATE_COOKIE, value, maxAge = maxAge, path = client.callbackPath, httpOnly = true, secure = secureCookies,
        extensions = mapOf("SameSite" to "Lax"),
    )
    suspend fun ApplicationCall.begin(handle: String): String {
        val start = withContext(Dispatchers.IO) { flow.start(handle) }
        response.cookies.append(stateCookie(start.state, 600))
        return start.redirectUrl
    }
    suspend fun ApplicationCall.beginAndRedirect(handle: String?) {
        try {
            respondRedirect(begin(handle.orEmpty()))
        } catch (e: AtvoleException) {
            onFailed(e.message ?: "sign-in failed")
        }
    }

    get(client.metadataPath) {
        val metadata = client.metadataJson
        if (metadata == null) call.respondText("not found", status = HttpStatusCode.NotFound)
        else call.respondText(metadata, ContentType.Application.Json)
    }
    get(client.startPath) { call.beginAndRedirect(call.request.queryParameters["handle"]) }
    post(client.startPath) {
        if (!call.request.contentType().match(ContentType.Application.Json)) {
            call.beginAndRedirect(call.receiveParameters()["handle"])
            return@post
        }
        val handle = runCatching { Json.parseToJsonElement(call.receiveText()).jsonObject["handle"] as? JsonPrimitive }
            .getOrNull()?.content.orEmpty()
        val answer = try {
            buildJsonObject { put("url", JsonPrimitive(call.begin(handle))) }
        } catch (e: AtvoleException) {
            call.respondText(buildJsonObject { put("error", JsonPrimitive(e.message ?: "sign-in failed")) }.toString(), ContentType.Application.Json, HttpStatusCode.BadRequest)
            return@post
        }
        call.respondText(answer.toString(), ContentType.Application.Json)
    }
    get(client.callbackPath) {
        val params = call.request.queryParameters.entries().associate { it.key to it.value.first() }
        val state = call.request.cookies[STATE_COOKIE]
        call.response.cookies.append(stateCookie("", 0))
        val signedIn = try {
            withContext(Dispatchers.IO) { flow.finish(params, state) }
        } catch (e: AtvoleException) {
            call.onFailed(e.message ?: "sign-in failed")
            return@get
        }
        call.onSignedIn(signedIn)
    }
}
