package cafe.kasey.atvole

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * A sign-in that went to the authorization server and waits for the browser to come back. It holds a one-time DPoP
 * private key and PKCE verifier, so keep it server-side only. [toJson] / [fromJson] are there for a database store.
 */
@Serializable
public class PendingSignIn internal constructor(
    internal val issuer: String,
    internal val authorizationEndpoint: String,
    internal val tokenEndpoint: String,
    internal val parEndpoint: String,
    internal val revocationEndpoint: String?,
    internal val verifier: String,
    internal val dpopKey: String,
    internal val expectedDid: String?,
    internal val nonce: String?,
    internal val startedAt: Long,
) {
    public val started: Instant get() = Instant.ofEpochSecond(startedAt)

    public fun toJson(): String = Json.encodeToString(serializer(), this)

    public companion object {
        public fun fromJson(json: String): PendingSignIn = Json.decodeFromString(serializer(), json)
    }
}

/**
 * Where pending sign-ins wait between [SignInFlow.start] and [SignInFlow.finish], keyed by state.
 * [InMemoryPendingStore] suits one server process; with several, back this with a shared table.
 */
public interface PendingStore {
    public fun put(state: String, pending: PendingSignIn, expires: Instant)

    /** Removes and returns the sign-in for [state], if it is there and hasn't expired at [now]. Each state works once. */
    public fun take(state: String, now: Instant): PendingSignIn?
}

public class InMemoryPendingStore(private val capacity: Int = 10_000) : PendingStore {
    private val entries = ConcurrentHashMap<String, Pair<PendingSignIn, Instant>>()

    override fun put(state: String, pending: PendingSignIn, expires: Instant) {
        val now = Instant.now()
        entries.entries.removeIf { it.value.second.isBefore(now) }
        if (entries.size >= capacity) throw AtvoleException("too many sign-ins at once; try again in a few minutes")
        entries[state] = pending to expires
    }

    override fun take(state: String, now: Instant): PendingSignIn? =
        entries.remove(state)?.takeIf { !it.second.isBefore(now) }?.first
}
