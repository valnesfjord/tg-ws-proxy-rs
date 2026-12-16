package io.github.valnesfjord.tgwsproxyrs

/**
 * Keep a single persisted command line for the activity, tile and boot receiver.
 * Follow split_cli_args quoting and preserve the original spelling of values.
 */
internal class RelayArgs(private val args: String) {
    private val flags = mutableListOf<IntRange>()
    var enabled = false
        private set
    val editable: Boolean
    val blockedByPin: Boolean

    init {
        var quote: Char? = null
        var escaped = false
        var start = 0
        var expectTiers = false
        var normalPinned = false
        var relayPinned = false
        val token = StringBuilder()
        fun finish(end: Int) {
            val arg = token.toString()
            if (arg.isNotEmpty()) {
                if (expectTiers && "relay" in arg.split(',')) relayPinned = true
                expectTiers = false
            }
            val option = arg.substringBefore('=')
            if (option == "--pinned-upstream" || option == "--pinned-media-upstream") {
                if (option == "--pinned-upstream") normalPinned = true
                expectTiers = '=' !in arg
                if (!expectTiers && "relay" in arg.substringAfter('=').split(',')) relayPinned = true
            }
            when (arg) {
                "--relay" -> {
                    enabled = true
                    flags.add(start until end)
                }
                "--relay-allow-default-domains" -> flags.add(start until end)
            }
            token.clear()
            start = end + 1
        }
        args.forEachIndexed { index, c ->
            when {
                escaped -> {
                    token.append(c)
                    escaped = false
                }
                c == '\\' && quote != '\'' -> escaped = true
                c == quote -> quote = null
                quote != null -> token.append(c)
                c == '\'' || c == '"' -> quote = c
                c.isWhitespace() -> finish(index)
                else -> token.append(c)
            }
        }
        val complete = quote == null && !escaped
        if (complete) finish(args.length)
        // Media inherits the normal pin unless it has its own list. Never
        // silently broaden the user's route policy by removing a pin.
        blockedByPin = if (enabled) relayPinned else normalPinned && !relayPinned
        editable = complete && !blockedByPin
    }

    fun withEnabled(value: Boolean): String {
        if (!editable || value == enabled) return args
        if (value) return if (args.isBlank()) "--relay" else "$args --relay"
        return flags.asReversed().fold(args) { line, range -> line.removeRange(range) }.trim()
    }
}
