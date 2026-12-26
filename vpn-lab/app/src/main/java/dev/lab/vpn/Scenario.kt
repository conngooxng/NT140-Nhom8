package dev.lab.vpn

/**
 * Lab scenario under test. The VPN service adapts its routing/leak behavior
 * based on the selected scenario (later tasks wire scenario-specific knobs).
 */
enum class Scenario {
    BASELINE,
    CLOUD,
    DNS_LEAK,
    WEAK_CONFIG,
    UNENCRYPTED_TUNNEL,
    KILL_SWITCH,
    TRACKING,
    TUNNEL_HIJACK,
    OBFUSCATED
}
