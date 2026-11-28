package cafe.kasey.atvole

/** Anything that stops a sign-in. The message is written to be shown to the person signing in. */
public class AtvoleException(message: String) : Exception(message)

/** An atproto DID. Only the two methods atproto blesses: `did:plc` and (hostname-only) `did:web`. */
@JvmInline
public value class Did private constructor(public val value: String) {
    override fun toString(): String = value

    public companion object {
        private val PATTERN = Regex("^did:(plc:[a-z2-7]{24}|web:[a-zA-Z0-9.%-]+)$")

        public fun of(raw: String): Did {
            val d = raw.trim()
            if (d.length > 2048 || !PATTERN.matches(d)) throw AtvoleException("not an atproto DID: $d")
            return Did(d)
        }

        public fun parseOrNull(raw: String): Did? = runCatching { of(raw) }.getOrNull()
    }
}

/** An atproto handle, a domain name like `alice.bsky.social`: lowercased, without the `@`. */
@JvmInline
public value class Handle private constructor(public val value: String) {
    override fun toString(): String = value

    public companion object {
        private val PATTERN = Regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

        public fun of(raw: String): Handle {
            val h = raw.trim().removePrefix("@").lowercase()
            if (h.length > 253 || !PATTERN.matches(h)) throw AtvoleException("not a handle: $h")
            return Handle(h)
        }

        public fun parseOrNull(raw: String): Handle? = runCatching { of(raw) }.getOrNull()
    }
}

/** What an account's bluesky profile record says, for prefilling a new account. */
public class Profile(
    public val displayName: String?,
    public val description: String?,
    /** The avatar's bytes (≤ 1 MB), if there is one. */
    public val avatar: ByteArray?,
)

/**
 * Someone atproto vouched for. [did] is who they are, for good; [handle] is the name it currently goes by, checked in
 * both directions; [pds] is where their data lives.
 */
public class SignedIn internal constructor(
    public val did: Did,
    public val handle: Handle,
    public val pds: String,
    private val loadProfile: () -> Profile?,
) {
    /** Fetches their profile from their PDS (a network call; null when they have none or it can't be read). */
    public fun profile(): Profile? = runCatching(loadProfile).getOrNull()

    override fun toString(): String = "SignedIn(did=$did, handle=$handle, pds=$pds)"

    public companion object {
        /** For tests and fakes of [SignInFlow]. */
        public fun of(did: Did, handle: Handle, pds: String = "https://pds.invalid", profile: () -> Profile? = { null }): SignedIn =
            SignedIn(did, handle, pds, profile)
    }
}

/** The start of a sign-in: send the browser to [redirectUrl], and keep [state] with that browser (a cookie). */
public class SignInStart(public val state: String, public val redirectUrl: String)

/** What a sign-in page needs. [Atvole] is the real one; implement it to fake sign-in in your own tests. */
public interface SignInFlow {
    public val client: ClientConfig

    /** Starts signing in as [input]: a handle (`@` optional), a DID, or a server like `bsky.social` / `https://…`. */
    public fun start(input: String): SignInStart

    /**
     * Finishes from the callback's query [params]. [browserState] is the state kept with the browser at [start]
     * (null if it has none); a mismatch means the sign-in was started elsewhere and is refused.
     */
    public fun finish(params: Map<String, String>, browserState: String?): SignedIn
}
