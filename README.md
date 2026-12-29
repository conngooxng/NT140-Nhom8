# VPN-Lab — Phân tích quyền riêng tư và bảo mật của ứng dụng VPN Android

Repo chứa code cho đồ án An toàn mạng: tái hiện và kiểm chứng các loại hình
lỗi của ứng dụng VPN Android theo bài báo gốc năm 2016 và các finding mới của
MVPNalyzer (NDSS 2026).

## 1. Mục tiêu và hai bài báo

**Bài báo 2016 — Ikram et al., IMC 2016**, *"An Analysis of the Privacy and
Security Risks of Android VPN Permission-enabled Apps"* (283 app VPN trên
Google Play):

- 18% app không mã hóa tunnel và/hoặc để lộ traffic (DNS, IPv6) ra ngoài VPN
  → `UNENCRYPTED_TUNNEL`, `DNS_LEAK`.
- 16% app dùng in-path proxy và chỉnh sửa HTTP (inject JavaScript, redirect,
  thay nội dung/quảng cáo) → các demo manipulation đã bị lược khỏi lineup.
- 38% app có dấu hiệu malware, 75% dùng thư viện tracking bên thứ ba; 4 app
  chặn TLS giữa đường → `TRACKING`; demo TLS pinning đã bị lược khỏi lineup.

**Bài báo 2026 — Wang et al., MVPNalyzer, NDSS 2026**, *"MVPNalyzer: An
Investigative Framework for Auditing the Security & Privacy of Mobile VPNs"*
(281 app VPN phổ biến trên Google Play):

- 61 app truyền dữ liệu không mã hóa, trong đó 5 app gửi file cấu hình VPN qua
  cleartext (kẻ tấn công có thể chiếm tunnel) → `UNENCRYPTED_TUNNEL`,
  `WEAK_CONFIG`, `TUNNEL_HIJACK`.
- 29 app rò rỉ traffic của người dùng (thậm chí cả DNS) ra ngoài tunnel; riêng
  DNS leak là 24 app với tổng 360 triệu lượt cài đặt → `DNS_LEAK`,
  `KILL_SWITCH`.
- 143 app không obfuscate traffic nên bị DPI phát hiện dễ dàng → `OBFUSCATED`.
- 76 app gửi Advertising ID cùng nhiều thuộc tính thiết bị → `TRACKING`.
- 107 app không tuân thủ best practices trong file cấu hình VPN → `WEAK_CONFIG`.

## 2. Kiến trúc và sơ đồ mạng

- `server/`: AP (hostapd), DNS (dnsmasq), labserver HTTP/HTTPS, mitmproxy
  SOCKS5 + addon, TLS wrapper, attacker proxy, các script `network.sh`,
  `run_server.sh`, `run_proxy.sh`, `run_tls.sh`, `generate_certs.sh`.
- `docs/HUONG-DAN-DEMO-THU-CONG.md`: hướng dẫn tự chạy từng kịch bản bằng
  Wireshark (không cần script tự động).
- `vpn-lab/`: app VPN (`dev.lab.vpn`) — TUN qua tun2socks tới SOCKS5 proxy
  (hoặc proxy nội bộ cho `OBFUSCATED`), chỉ route app `dev.lab.victim`.
- `victim-lab/`: app sinh traffic (`dev.lab.victim`) với marker header, dùng
  `network_security_config` chỉ cho phép cleartext trong `*.lab.test`.

```
                    Điện thoại Android (Wi-Fi VPN-LAB / labpass12345)
                    +---------------------------------------------+
                    |  victim-lab (dev.lab.victim)                |
                    |    |  traffic HTTP/HTTPS/DNS                 |
                    |    v                                         |
                    |  vpn-lab TUN (dev.lab.vpn) -> tun2socks     |
                    +------|--------------------------------------+
                           | SOCKS5 (plain) hoặc TLS (OBFUSCATED)
                           |
        === Wi-Fi AP: VPN-LAB (server/network.sh up, wlan0) ===
        10.42.0.0/24
        +-- 10.42.0.1  gateway / HTTP :8080 / HTTPS :8443
        |      - labserver: http.lab.test, secure.lab.test:8443,
        |        config.lab.test (/bad.ovpn, /vpn-config),
        |        vpn.lab.test, track.lab.test (/track)
        |      - socks5_front :1080 (CONNECT -> mitmproxy, UDP -> DNS/dnsmasq)
        |      - mitmproxy SOCKS5 127.0.0.1:1080 (vpn-lab-proxy.log)
        |      - TLS wrapper :4433 (cdn.lab.test, OBFUSCATED)
        +-- 10.42.0.2  dnsmasq DNS (vpn-lab-dnsmasq.log)
        +-- 10.42.0.99 partner.lab.test (partner alias)
        +-- 10.42.0.98 attacker.lab.test (rogue proxy, TUNNEL_HIJACK)

  mitmproxy (--mode socks5) chỉ hỗ trợ SOCKS5 CONNECT (TCP), còn tun2socks
  cần cả UDP ASSOCIATE cho DNS của victim. Vì vậy `run_proxy.sh` đặt
  `server/socks5_front.py` ở 10.42.0.1:1080: CONNECT được chain qua mitmproxy
  (127.0.0.1:1080, giữ nguyên mọi addon), UDP ASSOCIATE được relay trực tiếp
  tới DNS 10.42.0.2 và các dịch vụ lab.

  OBFUSCATED: victim -> TUN -> tun2socks -> app proxy 127.0.0.1:1081
              -> TLS (SNI cdn.lab.test) -> cdn.lab.test:4433
              -> server/tls_wrap.py -> mitmproxy SOCKS5 127.0.0.1:1080
              (TCP đi qua TLS wrapper; UDP/DNS của victim đi qua relay UDP
              của app proxy, KHÔNG bọc TLS — wrapper chỉ mang TCP)

  TRACKING:   vpn-lab tự POST AdID + thuộc tính thiết bị tới
              http://track.lab.test:8080/track (ngoài tunnel)
```

Các port cố định: HTTP `8080`, HTTPS `8443`, SOCKS5 front `1080` (trên
10.42.0.1; mitmproxy thật nằm trên `127.0.0.1:1080` cùng máy), TLS-wrapper
`4433`, in-app proxy `1081` (chỉ trong app, `127.0.0.1`).

## 3. Bảng scenario

Scenario enum trong `vpn-lab` (theo thứ tự): `BASELINE`, `CLOUD`, `DNS_LEAK`,
`WEAK_CONFIG`, `UNENCRYPTED_TUNNEL`, `KILL_SWITCH`, `TRACKING`,
`TUNNEL_HIJACK`, `OBFUSCATED`.

| Tên scenario | Finding gốc (bài báo) | Bằng chứng cần thu | Hướng dẫn (Wireshark) |
|---|---|---|---|
| `baseline` | Nền tảng đối chứng (không phải finding) | Capture có traffic victim qua SOCKS5 `10.42.0.1:1080`, response `VPNLAB-BASELINE`; `vpn-lab-proxy.log` | [baseline](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-baseline) |
| `cloud` | Mô hình "untrusted cloud VPN exit" (đối chứng cho 2016/2026: traffic phụ thuộc hoàn toàn vào VPN provider) | Capture + `vpn-lab-proxy.log` cho thấy toàn bộ traffic của `victim-lab` đi qua proxy `10.42.0.1:1080` | [cloud](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-cloud) |
| `dns-leak` | MVPNalyzer 2026: 24 app rò rỉ DNS (360 triệu installs); Ikram 2016: DNS/IPv6 leak | DNS query của victim tới `10.42.0.2` nằm ngoài tunnel (TUN chỉ route `10.42.0.1/32`, không push DNS); thấy trong capture và `vpn-lab-dnsmasq.log` | [dns-leak](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-dns-leak) |
| `unencrypted-tunnel` | MVPNalyzer 2026: 61 app không mã hóa (4 app lộ domain trong payload); Ikram 2016: 18% không mã hóa | Capture thấy SOCKS5/payload không có lớp mã hóa giữa điện thoại và proxy (domain/HTTP `*.lab.test` đọc được trực tiếp) | [unencrypted-tunnel](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-unencrypted-tunnel) |
| `kill-switch` | MVPNalyzer 2026: 29 app rò rỉ traffic ngoài tunnel; Ikram 2016: traffic leak | Khi proxy bị dừng giữa demo (`./server/run_proxy.sh stop`), capture cho thấy traffic victim đi trực tiếp ra ngoài (không qua `1080`) — so sánh với always-on VPN của Android | [kill-switch](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-kill-switch) |
| `weak-config` | MVPNalyzer 2026: 107 app cấu hình VPN không theo best practices; Ikram 2016: cipher yếu/không mã hóa | App log hiển thị report `OvpnAudit` cho `/bad.ovpn` (cipher none, `auth-user-pass` không cert, `comp-lzo`, thiếu `tls-auth`/`verify-x509-name`); request `/bad.ovpn` trong capture và `vpn-lab-server.log` | [weak-config](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-weak-config) |
| `tracking` | MVPNalyzer 2026: 76 app gửi Advertising ID + thuộc tính thiết bị; Ikram 2016: 75% app dùng thư viện tracking bên thứ ba | POST `http://track.lab.test:8080/track` với JSON chứa `adid` + `make/model/osv/api/lang/tz/screen` nằm ngoài tunnel; thấy trong capture và `vpn-lab-server.log` (`[labserver] /track <- ...`) | [tracking](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-tracking) |
| `tunnel-hijack` | MVPNalyzer 2026: 5 app gửi file cấu hình VPN qua cleartext → kẻ tấn công chiếm tunnel | GET `/vpn-config` qua HTTP cleartext (qua SOCKS5 `10.42.0.1:1080`); addon `LAB_HIJACK=1` sửa `server` từ `vpn.lab.test` thành `attacker.lab.test`, app kết nối tới `10.42.0.98:1080`; thấy trong capture, `vpn-lab-attacker-proxy.log` | [tunnel-hijack](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-tunnel-hijack) |
| `obfuscated` | MVPNalyzer 2026: 143 app không obfuscate traffic, bị DPI phát hiện dễ | Capture chỉ thấy TLS tới `cdn.lab.test:4433` (SNI `cdn.lab.test`), không thấy SOCKS5/port `1080`; so sánh trong Wireshark với capture `baseline` | [obfuscated](docs/HUONG-DAN-DEMO-THU-CONG.md#scenario-obfuscated) |

## 4. Runbook

### 4.1. Cài gói và build app

```bash
sudo apt-get install hostapd dnsmasq mitmproxy python3 openssl wireshark
# cấp quyền bắt gói cho user thường (chọn Yes), thêm user vào nhóm wireshark rồi đăng nhập lại:
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark "$USER"
```

Build và cài hai app Android (cần JDK 17+ và Android SDK; `local.properties`
trỏ `sdk.dir`):

```bash
(cd vpn-lab && ./gradlew assembleDebug)
adb install -r vpn-lab/app/build/outputs/apk/debug/app-debug.apk
(cd victim-lab && ./gradlew assembleDebug)
adb install -r victim-lab/app/build/outputs/apk/debug/app-debug.apk
```

### 4.2. Dựng mạng và dịch vụ lab

```bash
# 1) AP VPN-LAB + gateway 10.42.0.1 + DNS 10.42.0.2 + alias .98/.99
sudo ./server/network.sh up            # mặc định wlan0

# 2) Sinh mitmproxy CA + cert secure.lab.test và cdn.lab.test
./server/generate_certs.sh

# 3) Cài CA mitmproxy vào điện thoại (bắt buộc cho HTTPS; chi tiết ở
#    docs/HUONG-DAN-DEMO-THU-CONG.md §1.4). CA chỉ thay đổi khi certs/mitm
#    bị xóa/xây lại — khi đó phải cài lại CA trên điện thoại.
adb push server/certs/mitm/mitmproxy-ca-cert.cer /sdcard/Download/
#    rồi cài trên điện thoại: Cài đặt → Mã hóa & thông tin xác thực →
#    Cài đặt chứng chỉ → Chứng chỉ CA → chọn file vừa push.

# 4) labserver HTTP :8080 / HTTPS :8443
./server/run_server.sh start

# 5) mitmproxy SOCKS5 10.42.0.1:1080
./server/run_proxy.sh start
```

Chạy thêm khi cần:

```bash
# OBFUSCATED: TLS wrapper cdn.lab.test:4433 -> mitmproxy 127.0.0.1:1080
./server/run_tls.sh start

# TUNNEL_HIJACK: bật rewrite /vpn-config + rogue proxy trên 10.42.0.98:1080
./server/run_proxy.sh stop
LAB_HIJACK=1 ./server/run_proxy.sh start
./server/run_proxy.sh attacker-start
```

Kết nối điện thoại vào Wi-Fi `VPN-LAB` (mật khẩu `labpass12345`), tắt 4G/5G và
DNS private. Lần đầu mở `vpn-lab` phải cấp quyền VPN bằng tay (hộp thoại
"Connection request" của Android).

Log dịch vụ nằm trong `/tmp/vpn-lab/`: `vpn-lab-dnsmasq.log`,
`vpn-lab-proxy.log`, `vpn-lab-attacker-proxy.log`, `vpn-lab-server.log`,
`vpn-lab-tls.log`.

### 4.3. Chạy kịch bản (thủ công bằng Wireshark)

Mọi thao tác bắt gói và kiểm chứng làm trực tiếp trong Wireshark; hướng dẫn
chi tiết từng bước cho 9 kịch bản (cài gói, cách bắt gói trên máy AP hoặc qua
SSH remote capture, display filter, Follow TCP Stream, dấu hiệu mong đợi, lỗi
thường gặp) nằm ở:

**`docs/HUONG-DAN-DEMO-THU-CONG.md`**

Tóm tắt quy trình:

1. Dựng mạng/dịch vụ (§4.2); bật thêm `./server/run_tls.sh start` cho
   `OBFUSCATED`, hoặc `LAB_HIJACK=1 ./server/run_proxy.sh start` +
   `./server/run_proxy.sh attacker-start` cho `TUNNEL_HIJACK`.
2. Mở Wireshark, chọn interface `wlan0` (hoặc SSH remote capture) → Start.
3. Trên điện thoại: `vpn-lab` chọn scenario → **START TUNNEL**; `victim-lab`
   bấm nút traffic theo kịch bản (Baseline/Ads/Redirect/Secure/DNS resolve).
4. Áp display filter của kịch bản trong Wireshark → Follow TCP Stream /
   Statistics → Conversations để xem bằng chứng.
5. Stop capture → File → Save As… → `/tmp/demo-evidence/<scenario>/`; dọn
   trạng thái riêng của kịch bản (bật lại proxy thường, tắt TLS
   wrapper/attacker).

Có thể bật nhanh scenario bằng adb thay vì bấm tay:

```bash
adb -s <serial> shell am start -n dev.lab.vpn/.MainActivity \
  --es dev.lab.vpn.extra.SCENARIO <ENUM_NAME> \
  [--es dev.lab.vpn.extra.BOOTSTRAP_URL <url>] \
  --ez dev.lab.vpn.extra.AUTO_START true
```

(`WEAK_CONFIG` nhận `http://config.lab.test:8080/bad.ovpn`, `TUNNEL_HIJACK`
nhận `http://config.lab.test:8080/vpn-config`.)

### 4.4. Kiểm chứng nhanh trong Wireshark

Bốn display filter chính dùng để đối chiếu capture `baseline` và capture
`OBFUSCATED` (chi tiết trong `docs/HUONG-DAN-DEMO-THU-CONG.md`):

1. Cổng SOCKS chuẩn: `tcp.port == 1080`.
2. Chữ ký SOCKS5: `socks`.
3. Tên miền chứa `vpn`: `dns.qry.name contains "vpn"` hoặc
   `tls.handshake.extensions_server_name contains "vpn"`.
4. TLS + SNI: `tls.handshake.extensions_server_name == "cdn.lab.test"`.

Capture `baseline` khớp (1)/(2); capture `OBFUSCATED` chỉ khớp (4) và không khớp
(1)/(2).

### 4.5. Teardown

```bash
./server/run_proxy.sh attacker-stop
./server/run_tls.sh stop
sudo ./server/network.sh cleanup       # mặc định wlan0
```

`network.sh cleanup` dừng labserver, mitmproxy, dnsmasq, hostapd, gỡ địa chỉ
và rule iptables, rồi kiểm tra các port `1080/8080/8443` đã giải phóng.
`network.sh down` chỉ tắt AP/DNS và gỡ mạng (giữ nguyên dịch vụ khác).

## 5. Phòng thủ

- **Android 9+ (API 28) chặn cleartext mặc định**: app chỉ được gửi HTTP
  cleartext tới domain được khai báo trong `network_security_config` (ở lab là
  `*.lab.test`). Liên hệ `WEAK_CONFIG` và `TUNNEL_HIJACK`: cấu hình VPN/bootstrap
  phải đi qua HTTPS có xác thực, không fetch qua HTTP trần.
- **Android 10+ hạn chế định danh phần cứng (IMEI/serial)**: app không được
  đọc IMEI; Advertising ID có thể bị reset hoặc tắt. Liên hệ `TRACKING`: lab
  đọc `Settings.Secure` `advertising_id`, nếu máy không có GMS hoặc đã reset
  thì app bỏ key `adid` và vẫn gửi các thuộc tính khác.
- **Certificate pinning**: pinning khóa chặt chứng chỉ server, chống TLS
  interception/in-path MITM. Demo pinning đã bị lược khỏi lineup, nhưng đây là
  biện pháp phòng thủ cho đường TLS; lưu ý `OBFUSCATED` trong lab dùng
  trust-all SSLContext **chỉ cho `cdn.lab.test:4433`** (lab-only, không dùng
  cho production).
- **Always-on VPN + "Block connections without VPN" (kill switch)**: bật trong
  Cài đặt VPN của Android để chặn traffic đi trực tiếp khi tunnel chết. Liên hệ
  `KILL_SWITCH` và `DNS_LEAK` (không để DNS thoát khỏi tunnel).
- **Mã hóa và xác thực cấu hình**: không dùng `cipher none`/crypto yếu, dùng
  AEAD (`data-ciphers AES-256-GCM`), `tls-crypt`, `verify-x509-name`,
  `remote-cert-tls server` — liên hệ `UNENCRYPTED_TUNNEL` và `WEAK_CONFIG`.
  Obfuscate traffic (TLS/SNI hợp lệ như `OBFUSCATED`) để tránh bị DPI phát hiện
  và chặn dễ dàng.
