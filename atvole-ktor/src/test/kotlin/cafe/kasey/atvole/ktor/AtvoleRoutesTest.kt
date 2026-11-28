package cafe.kasey.atvole.ktor

import cafe.kasey.atvole.AtvoleException
import cafe.kasey.atvole.ClientConfig
import cafe.kasey.atvole.Did
import cafe.kasey.atvole.Handle
import cafe.kasey.atvole.SignInFlow
import cafe.kasey.atvole.SignInStart
import cafe.kasey.atvole.SignedIn
import io.ktor.client.plugins.cookies.HttpCookies
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.http.parameters
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Signs in whoever's handle was typed, with no network. */
private class FakeFlow(override val client: ClientConfig) : SignInFlow {
    override fun start(input: String): SignInStart {
        val handle = Handle.parseOrNull(input.removePrefix("@")) ?: throw AtvoleException("can't find @$input")
        return SignInStart("state-$handle", "https://auth.test/authorize?for=$handle")
    }

    override fun finish(params: Map<String, String>, browserState: String?): SignedIn {
        val state = params["state"] ?: throw AtvoleException("no state")
        if (browserState != state) throw AtvoleException("that sign-in was started in another browser")
        return SignedIn.of(Did.of("did:web:${state.removePrefix("state-")}"), Handle.of(state.removePrefix("state-")))
    }
}

class AtvoleRoutesTest {
    private val config = ClientConfig.of("https://app.test", clientName = "app")

    /** The test client speaks plain http, so it only sends the state cookie back when it isn't Secure. */
    private fun ApplicationTestBuilder.app(secure: Boolean = false) {
        application {
            routing {
                atvole(FakeFlow(config), secureCookies = secure, onFailed = { respondRedirect("/?error=$it") }) { who ->
                    respondText("hello ${who.handle} (${who.did})")
                }
            }
        }
    }

    private fun ApplicationTestBuilder.browser() = createClient { install(HttpCookies); followRedirects = false }

    @Test
    fun `a script starts with json, the browser comes back and is signed in`() = testApplication {
        app()
        val browser = browser()
        val start = browser.post("/atvole/start") {
            contentType(ContentType.Application.Json)
            setBody("""{"handle":"@alice.test"}""")
        }
        assertEquals("""{"url":"https://auth.test/authorize?for=alice.test"}""", start.bodyAsText())
        assertTrue(start.headers["Set-Cookie"]!!.contains("Path=/atvole/callback"))

        val back = browser.get("/atvole/callback?state=state-alice.test")
        assertEquals("hello alice.test (did:web:alice.test)", back.bodyAsText())
    }

    @Test
    fun `the state cookie is Secure, HttpOnly and SameSite=Lax by default for https apps`() = testApplication {
        application { routing { atvole(FakeFlow(config)) { respondText("hi") } } }
        val cookie = browser().get("/atvole/start?handle=alice.test").headers["Set-Cookie"]!!
        assertTrue("Secure" in cookie && "HttpOnly" in cookie && "SameSite=Lax" in cookie, cookie)
    }

    @Test
    fun `a plain form or link redirects straight to the authorization server`() = testApplication {
        app()
        val form = browser().submitForm("/atvole/start", parameters { append("handle", "alice.test") })
        assertEquals(HttpStatusCode.Found, form.status)
        assertEquals("https://auth.test/authorize?for=alice.test", form.headers["Location"])
        assertEquals("https://auth.test/authorize?for=alice.test", browser().get("/atvole/start?handle=alice.test").headers["Location"])
    }

    @Test
    fun `failures reach the app as a message`() = testApplication {
        app()
        val json = browser().post("/atvole/start") {
            contentType(ContentType.Application.Json)
            setBody("""{"handle":"nope"}""")
        }
        assertEquals(HttpStatusCode.BadRequest, json.status)
        assertEquals("""{"error":"can't find @nope"}""", json.bodyAsText())
        assertEquals("/?error=can't find @nope", browser().get("/atvole/start?handle=nope").headers["Location"])
        // a callback without this browser's cookie
        assertEquals("/?error=that sign-in was started in another browser", browser().get("/atvole/callback?state=state-alice.test").headers["Location"])
    }

    @Test
    fun `the client metadata is served for https apps only`() = testApplication {
        app()
        val meta = browser().get("/atvole/client-metadata.json")
        assertEquals(ContentType.Application.Json, meta.contentType()?.withoutParameters())
        assertTrue(meta.bodyAsText().contains("\"client_id\":\"https://app.test/atvole/client-metadata.json\""))
    }
}
