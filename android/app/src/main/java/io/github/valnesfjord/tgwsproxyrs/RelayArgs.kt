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

    init {
        var quote: Char? = null
        var escaped = false
        var start = 0
        val token = StringBuilder()
        fun finish(end: Int) {
            when (token.toString()) {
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
        editable = quote == null && !escaped
        if (editable) finish(args.length)
    }

    fun withEnabled(value: Boolean): String {
        if (!editable || value == enabled) return args
        if (value) return if (args.isBlank()) "--relay" else "$args --relay"
        return flags.asReversed().fold(args) { line, range -> line.removeRange(range) }.trim()
    }
}
