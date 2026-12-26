package dev.lab.vpn

/**
 * Static audit of an OpenVPN client config (the WEAK_CONFIG scenario).
 *
 * Pure logic (no Android imports) so it can be unit-tested on the JVM. It
 * flags five categories of weakness, matching MVPNalyzer's config analysis:
 * insecure ciphers, username/password auth without a client certificate,
 * deprecated directives, and missing control-channel / server-identity
 * hardening. Lines it cannot classify are counted (not rejected) so a
 * malformed or exotic file never crashes the audit.
 *
 * [format] renders a [Report] as a human-readable bullet list for the log.
 */
object OvpnAudit {

    /** All directives the audit understands; anything else is "unknown". */
    private val KNOWN_DIRECTIVES = setOf(
        "client", "dev", "remote", "proto", "cipher", "data-ciphers", "auth",
        "auth-user-pass", "cert", "key", "ca", "comp-lzo", "compress",
        "ns-cert-type", "tun-ipv6", "tls-auth", "tls-crypt", "tls-crypt-v2",
        "verify-x509-name", "remote-cert-tls", "peer-fingerprint", "verify-tls",
        "redirect-gateway", "resolv-retry", "nobind", "persist-key",
        "persist-tun", "mute-replay-warnings",
    )

    /** Deprecated OpenVPN directives reported by name. */
    private val DEPRECATED_DIRECTIVES = setOf(
        "comp-lzo", "compress", "ns-cert-type", "tun-ipv6",
    )

    /** Directives that provide a control-channel HMAC. */
    private val CONTROL_HMAC_DIRECTIVES = setOf("tls-auth", "tls-crypt", "tls-crypt-v2")

    /** Directives that pin the server identity. */
    private val SERVER_VERIFY_DIRECTIVES = setOf(
        "verify-x509-name", "remote-cert-tls", "peer-fingerprint", "verify-tls",
    )

    /**
     * Findings of one [audit] pass. Lists are deterministic: in each category
     * items appear in the order the offending line occurs in the config.
     *
     * @param insecureCipher   insecure cipher lines and the "cipher not set" default
     * @param weakAuth         true when [auth-user-pass] is used without a client cert+key
     * @param deprecated       deprecated directive names, in config order
     * @param missingHardening hardening checks that did not pass
     * @param unknownLines     non-blank, non-comment, `=`-free lines the audit did not recognise
     */
    data class Report(
        val insecureCipher: List<String>,
        val weakAuth: Boolean,
        val deprecated: List<String>,
        val missingHardening: List<String>,
        val unknownLines: Int,
    )

    /**
     * Audits an OpenVPN client config. Never throws: unclassifiable lines are
     * tallied in [Report.unknownLines].
     */
    fun audit(text: String): Report {
        val lines = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toList()

        val insecureCipher = mutableListOf<String>()
        val deprecated = mutableListOf<String>()
        var hasCipher = false
        var hasDataCiphers = false
        var hasAuthUserPass = false
        var hasCert = false
        var hasKey = false
        var hasControlHmac = false
        var hasServerVerify = false
        var unknownLines = 0

        for (line in lines) {
            if (line.startsWith("#")) continue

            val words = line.split(Regex("\\s+"))
            val directive = words[0]

            when {
                directive == "cipher" && words.getOrNull(1) == "none" ->
                    insecureCipher += "cipher none (no encryption)"
                directive == "cipher" && words.getOrNull(1) == "BF-CBC" ->
                    insecureCipher += "cipher BF-CBC (Blowfish, CVE-2016-6329)"
                directive == "cipher" && words.getOrNull(1) == "DES-EDE3-CBC" ->
                    insecureCipher += "cipher DES-EDE3-CBC (CVE-2016-2183)"
                directive == "data-ciphers" && words.getOrNull(1) == "none" ->
                    insecureCipher += "data-ciphers none (no encryption)"
            }

            if (directive == "cipher") hasCipher = true
            if (directive == "data-ciphers") hasDataCiphers = true

            if (directive == "auth-user-pass") hasAuthUserPass = true
            if (directive == "cert") hasCert = true
            if (directive == "key") hasKey = true

            if (directive in DEPRECATED_DIRECTIVES) deprecated += directive

            if (directive in CONTROL_HMAC_DIRECTIVES) hasControlHmac = true
            if (directive in SERVER_VERIFY_DIRECTIVES) hasServerVerify = true

            // An inline `=` line (e.g. `remote-cert-tls = server`) is a known
            // style, not an unknown directive; only genuine unknowns are tallied.
            if (directive !in KNOWN_DIRECTIVES && !line.contains("=")) unknownLines++
        }

        // OpenVPN <=2.4 falls back to Blowfish when no cipher is configured.
        if (!hasCipher && !hasDataCiphers) {
            insecureCipher += "cipher not set (OpenVPN <=2.4 defaults to Blowfish)"
        }

        val missingHardening = mutableListOf<String>()
        if (!hasControlHmac) {
            missingHardening += "no control-channel HMAC (tls-auth/tls-crypt)"
        }
        if (!hasServerVerify) {
            missingHardening += "no server identity verification (verify-x509-name/remote-cert-tls)"
        }

        return Report(
            insecureCipher = insecureCipher,
            weakAuth = hasAuthUserPass && !(hasCert && hasKey),
            deprecated = deprecated,
            missingHardening = missingHardening,
            unknownLines = unknownLines,
        )
    }

    /** Renders [report] as a bullet list, one `- item` line per finding. */
    fun format(report: Report): String = buildString {
        report.insecureCipher.forEach { appendLine("- $it") }
        if (report.weakAuth) {
            appendLine("- weak auth: auth-user-pass without a client cert and key")
        }
        report.deprecated.forEach { appendLine("- deprecated directive: $it") }
        report.missingHardening.forEach { appendLine("- $it") }
        if (report.unknownLines > 0) appendLine("${report.unknownLines} unknown lines")
    }
}
