# KILL_SWITCH proxy watchdog Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When the lab proxy dies mid-demo, the phone's `LabVpnService` detects it within ~5–10 s, removes its own TUN, and the victim's traffic genuinely exits directly — making the KILL_SWITCH demo's promised evidence real.

**Architecture:** A protected-socket TCP probe thread (watchdog) runs only for `Scenario.KILL_SWITCH` while the tunnel is up. N consecutive probe failures → teardown on `tunnelOps` + toast + notification removal. A generation counter prevents a stale watchdog from tearing down a newer tunnel.

**Spec:** the root-cause diagnosis + chosen option 1+2 from the 2026-12-29 session (chat): `run_proxy.sh stop` does NOT make Android remove the TUN (traffic was blackholed); the phone-side app must detect the dead proxy and tear its own tunnel down; docs/notice strings must stop claiming Android removes the TUN by itself.

## Global Constraints

- Follow existing patterns: pure logic in plain Kotlin objects (JVM-testable like `LeakConfig`); service code runs engine ops only on `tunnelOps`; UI touch-ups via `mainHandler`.
- Probe sockets **must** call `VpnService.protect()` **before** `connect()` — an unprotected probe would route into the TUN and pile sessions into the engine (the stuck-teardown problem).
- Constants (pinned): `WATCHDOG_INTERVAL_MS = 2000`, `WATCHDOG_PROBE_TIMEOUT_MS = 1500`, `WATCHDOG_FAILURES = 3` → detection ≈ 6 s on-LAN (RST ≈ instant), ≈ 10.5 s worst case.
- Do not restructure existing files; no other scenario's behavior changes.

## Review Focus

- **Unprotected probe socket** → loops into TUN. Pinned by code review step in Task 2 (can't unit-test protect()).
- **Stale watchdog kills restarted tunnel** → generation check. Pinned by the generation guard in `startProxyWatchdog`; manual demo step 4 (restart) exercises it.
- **Watchdog started for wrong scenario** → only `KILL_SWITCH`. Pinned by unit test on `ProxyWatchdog.shouldStart` (Task 1 test).
- **Front-proxy log noise** (~1 line per probe) — accepted cosmetic side effect; documented in Task 3.

---

### Task 1: `ProxyWatchdog.kt` — pure decision logic + unit test

**Files:**
- Create: `vpn-lab/app/src/main/java/dev/lab/vpn/ProxyWatchdog.kt`
- Test: `vpn-lab/app/src/test/java/dev/lab/vpn/ProxyWatchdogTest.kt`

**Interfaces (produced):**
- `class WatchdogPolicy(private val failureThreshold: Int)`; `fun onSuccess()`, `fun onFailure(): Boolean` — true exactly when the failure count reaches `failureThreshold` (resets on success).
- `object ProxyWatchdog { fun shouldStart(scenario: Scenario): Boolean = scenario == Scenario.KILL_SWITCH }`

- [ ] **Step 1: Write failing tests** — `ProxyWatchdogTest.kt`: (a) 2 failures with threshold 3 → `false`, 3rd → `true`; (b) success between failures resets (2×fail, success, 2×fail → `false`); (c) `shouldStart(KILL_SWITCH)` true, `shouldStart(CLOUD)`, `shouldStart(BASELINE)` false.
- [ ] **Step 2: Run** `./gradlew testDebugUnitTest --tests "dev.lab.vpn.ProxyWatchdogTest"` (from `vpn-lab/`) → expected FAIL (classes missing).
- [ ] **Step 3: Implement** the two members above with KDoc mirroring the house style.
- [ ] **Step 4: Run** same command → PASS.
- [ ] **Step 5: Commit** `git add ... && git commit -m "feat(vpn): kill-switch watchdog policy"`

### Task 2: `LabVpnService.kt` — wire the watchdog

**Files:**
- Modify: `vpn-lab/app/src/main/java/dev/lab/vpn/LabVpnService.kt`

**Interfaces (consumes):** `WatchdogPolicy`, `ProxyWatchdog.shouldStart` from Task 1; `LabVpnService.protect(socket)` (existing, VpnService).

- [ ] **Step 1: Add fields** `private val watchdogActive = AtomicBoolean(false)`, `private val watchdogGeneration = AtomicLong(0)`.
- [ ] **Step 2: Hook start** — in `startTunnel(config)` right after `tunnel = t`: `if (ProxyWatchdog.shouldStart(config.scenario)) startProxyWatchdog(config.proxyHost, config.proxyPort)`.
- [ ] **Step 3: Hook cancel** — first line of `stopTunnel()`: `watchdogActive.set(false)`.
- [ ] **Step 4: Implement `startProxyWatchdog(host: String, port: Int)`** — daemon thread `"proxy-watchdog"`: `watchdogGeneration.incrementAndGet()` captured as `gen`; `watchdogActive.set(true)`; loop while `watchdogActive.get()`: probe = `Socket().use { protect(it); it.connect(InetSocketAddress(host, port), WATCHDOG_PROBE_TIMEOUT_MS) }` (IOException → failure); success → `policy.onSuccess()`, failure → if `policy.onFailure()` break. After loop: only if `watchdogActive.compareAndSet(true, false)` → tear down: `val gen0 = gen; tunnelOps.execute { if (watchdogGeneration.get() == gen0) stopTunnel() }`; `mainHandler.post { Toast…; stopForeground(STOP_FOREGROUND_REMOVE); stopSelf() }`. Toast text pinned: `"KILL_SWITCH: proxy dead — TUN removed; victim traffic now exits directly (leak)"`. Logcat via `Log.i(TAG, …)`.
- [ ] **Step 5: Constants** in companion: the three values from Global Constraints, with a KDoc note that the probe is protected (why) and that run_proxy.sh stop ⇒ RST ⇒ fast detection.
- [ ] **Step 6: Run** full unit tests `./gradlew testDebugUnitTest` → PASS; `./gradlew assembleDebug` → BUILD SUCCESSFUL.
- [ ] **Step 7: Commit** `git commit -m "feat(vpn): teardown KILL_SWITCH tunnel when lab proxy dies"`

### Task 3: Docs + notice strings

**Files:**
- Modify: `vpn-lab/app/src/main/java/dev/lab/vpn/LeakConfig.kt` (line 41–42)
- Modify: `vpn-lab/app/src/main/java/dev/lab/vpn/MainActivity.kt` (line 315)
- Modify: `docs/HUONG-DAN-DEMO-THU-CONG.md` (§3.5 lines 260–279; troubleshooting line 467–469)

- [ ] **Step 1: LeakConfig** KILL_SWITCH notice → `"KILL_SWITCH: proxy watchdog on; if the proxy dies the app removes the TUN and victim traffic exits directly (the leak)"`.
- [ ] **Step 2: MainActivity** log line → mention watchdog: `"KILL_SWITCH: start CLOUD tunnel; a watchdog removes the TUN seconds after the proxy dies; evidence: victim traffic exits direct (AP pcap)"`.
- [ ] **Step 3: Guide §3.5** — replace "Android gỡ TUN vì không có kill switch" mechanism text with: `run_proxy.sh stop` → watchdog phát hiện trong ~5–10 s (toast trên app) → app tự gỡ TUN → bấm **Baseline** lại → request đi **trực tiếp** tới `10.42.0.1:8080` (labserver log: source `10.42.0.193`, không phải `10.42.0.1`). Keep Wireshark expectations as-is (they describe outcomes, which now actually happen). Note the ~6 s wait before the re-fetch works.
- [ ] **Step 4: Troubleshooting entry (line 467)** — reword to match new behavior: nếu bấm lại ngay mà chưa thấy gì, đợi vài giây watchdog gỡ TUN; xem toast/logcat; chỉ khi proxy sống lại mà vẫn không được mới bất thường.
- [ ] **Step 5: Commit** `git commit -m "docs: kill-switch now really removes the TUN when the proxy dies"`

### Task 4: Manual verification (on the lab)

- [ ] Rebuild + install both APKs; `network.sh up`, `run_server.sh start`, `run_proxy.sh start`.
- [ ] Phone: KILL_SWITCH → START; victim Baseline → 200 via proxy (front log: `CONNECT 10.42.0.1:8080`).
- [ ] AP: `./server/run_proxy.sh stop` → within ~6 s the phone shows the toast, notification gone; Wireshark: no new `:1080` traffic.
- [ ] Victim: Baseline again → 200 **direct**; labserver log line has source `10.42.0.193`.
- [ ] Restart chain (`run_proxy.sh start`) + START TUNNEL again → works (stale-watchdog guard did not kill the new tunnel). Clean up.
