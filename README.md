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
  SOCKS5 + addon, TLS wrapper, attacker proxy, `network.sh`, `demo.sh`,
  `detect.sh`.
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
        |      - mitmproxy SOCKS5 :1080 (vpn-lab-proxy.log)
        |      - TLS wrapper :4433 (cdn.lab.test, OBFUSCATED)
        +-- 10.42.0.2  dnsmasq DNS (vpn-lab-dnsmasq.log)
        +-- 10.42.0.99 partner.lab.test (partner alias)
        +-- 10.42.0.98 attacker.lab.test (rogue proxy, TUNNEL_HIJACK)

  OBFUSCATED: victim -> TUN -> tun2socks -> app proxy 127.0.0.1:1081
              -> TLS (SNI cdn.lab.test) -> cdn.lab.test:4433
              -> server/tls_wrap.py -> mitmproxy SOCKS5 127.0.0.1:1080

  TRACKING:   vpn-lab tự POST AdID + thuộc tính thiết bị tới
              http://track.lab.test:8080/track (ngoài tunnel)
```

Các port cố định: HTTP `8080`, HTTPS `8443`, SOCKS5 `1080`, TLS-wrapper
`4433`, in-app proxy `1081` (chỉ trong app, `127.0.0.1`).

## 3. Bảng scenario

Scenario enum trong `vpn-lab` (theo thứ tự): `BASELINE`, `CLOUD`, `DNS_LEAK`,
`WEAK_CONFIG`, `UNENCRYPTED_TUNNEL`, `KILL_SWITCH`, `TRACKING`,
`TUNNEL_HIJACK`, `OBFUSCATED`.

| Tên scenario (`demo.sh`) | Finding gốc (bài báo) | Bằng chứng cần thu | Lệnh `demo.sh` |
|---|---|---|---|
| `baseline` | Nền tảng đối chứng (không phải finding) | `wlan0.pcap` có traffic victim qua SOCKS5 `10.42.0.1:1080`, response `VPNLAB-BASELINE`; `vpn-lab-proxy.log` | `./server/demo.sh baseline --device <serial>` |
| `cloud` | Mô hình "untrusted cloud VPN exit" (đối chứng cho 2016/2026: traffic phụ thuộc hoàn toàn vào VPN provider) | `wlan0.pcap` + `vpn-lab-proxy.log` cho thấy toàn bộ traffic của `victim-lab` đi qua proxy `10.42.0.1:1080` | `./server/demo.sh cloud --device <serial>` |
| `dns-leak` | MVPNalyzer 2026: 24 app rò rỉ DNS (360 triệu installs); Ikram 2016: DNS/IPv6 leak | DNS query của victim tới `10.42.0.2` nằm ngoài tunnel (TUN chỉ route `10.42.0.1/32`, không push DNS); thấy trong `wlan0.pcap` và `vpn-lab-dnsmasq.log` | `./server/demo.sh dns-leak --device <serial>` |
| `unencrypted-tunnel` | MVPNalyzer 2026: 61 app không mã hóa (4 app lộ domain trong payload); Ikram 2016: 18% không mã hóa | `wlan0.pcap` thấy SOCKS5/payload không có lớp mã hóa giữa điện thoại và proxy (domain/HTTP `*.lab.test` đọc được trực tiếp) | `./server/demo.sh unencrypted-tunnel --device <serial>` |
| `kill-switch` | MVPNalyzer 2026: 29 app rò rỉ traffic ngoài tunnel; Ikram 2016: traffic leak | Khi proxy bị dừng giữa demo, `wlan0.pcap` cho thấy traffic victim đi trực tiếp ra ngoài (không qua `1080`) — so sánh với always-on VPN của Android | `./server/demo.sh kill-switch --device <serial>` (giữa demo chạy `./server/run_proxy.sh stop`) |
| `weak-config` | MVPNalyzer 2026: 107 app cấu hình VPN không theo best practices; Ikram 2016: cipher yếu/không mã hóa | App log hiển thị report `OvpnAudit` cho `/bad.ovpn` (cipher none, `auth-user-pass` không cert, `comp-lzo`, thiếu `tls-auth`/`verify-x509-name`); request `/bad.ovpn` trong `wlan0.pcap` và `vpn-lab-server.log` | `./server/demo.sh weak-config --device <serial>` |
| `tracking` | MVPNalyzer 2026: 76 app gửi Advertising ID + thuộc tính thiết bị; Ikram 2016: 75% app dùng thư viện tracking bên thứ ba | POST `http://track.lab.test:8080/track` với JSON chứa `adid` + `make/model/osv/api/lang/tz/screen` nằm ngoài tunnel; thấy trong `wlan0.pcap` và `vpn-lab-server.log` (`[labserver] /track <- ...`) | `./server/demo.sh tracking --device <serial>` |
| `tunnel-hijack` | MVPNalyzer 2026: 5 app gửi file cấu hình VPN qua cleartext → kẻ tấn công chiếm tunnel | GET `/vpn-config` qua HTTP cleartext; addon `LAB_HIJACK=1` sửa `server` từ `vpn.lab.test` thành `attacker.lab.test`, app kết nối tới `10.42.0.98:1080`; thấy trong `wlan0.pcap`, `vpn-lab-attacker-proxy.log` | `./server/demo.sh tunnel-hijack --device <serial>` (cần `LAB_HIJACK=1` + `attacker-start`, xem runbook) |
| `obfuscated` | MVPNalyzer 2026: 143 app không obfuscate traffic, bị DPI phát hiện dễ | `wlan0.pcap` chỉ thấy TLS tới `cdn.lab.test:4433` (SNI `cdn.lab.test`), không thấy SOCKS5/port `1080`; `detect.sh` so sánh pcap plain và pcap obfuscated | `./server/demo.sh obfuscated --device <serial>` |

## 4. Runbook

### 4.1. Cài gói và build app

```bash
sudo apt-get install hostapd dnsmasq mitmproxy tcpdump python3 openssl tshark
# tùy chọn: cài nDPI để detect.sh in thêm kết quả classification
sudo apt-get install ndpi-utils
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

# 3) labserver HTTP :8080 / HTTPS :8443
./server/run_server.sh start

# 4) mitmproxy SOCKS5 10.42.0.1:1080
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
"Connection request" của Android); nếu chạy `demo.sh --device` lần đầu, hãy
cấp quyền trên màn hình điện thoại.

Log dịch vụ nằm trong `/tmp/vpn-lab/`: `vpn-lab-dnsmasq.log`,
`vpn-lab-proxy.log`, `vpn-lab-attacker-proxy.log`, `vpn-lab-server.log`,
`vpn-lab-tls.log`.

### 4.3. Chạy demo

```bash
./server/demo.sh <scenario> [--device <serial>] [--out <dir>]
```

- `<scenario>`: `baseline`, `cloud`, `dns-leak`, `unencrypted-tunnel`,
  `kill-switch`, `weak-config`, `tracking`, `tunnel-hijack`, `obfuscated`;
  script tự map sang enum `BASELINE`, `CLOUD`, `DNS_LEAK`,
  `UNENCRYPTED_TUNNEL`, `KILL_SWITCH`, `WEAK_CONFIG`, `TRACKING`,
  `TUNNEL_HIJACK`, `OBFUSCATED`.
- Thư mục evidence: `<out>/<scenario>/`, mặc định `evidence/<scenario>/`.
- Script chiếm quyền `tcpdump` để bắt `wlan0.pcap` (cần root/CAP_NET_RAW; nếu
  chạy dưới user thường script sẽ xin mật khẩu sudo bằng `sudo -v`). Nên chạy
  script bằng user thường để `adb` hoạt động; khi có `--device`, filter bỏ
  port adb (`5037`, `5555`).
- Có `--device <serial>`: script cảnh báo cấp quyền VPN thủ công lần đầu, rồi
  gọi:

  ```bash
  adb -s <serial> shell am start -n dev.lab.vpn/.MainActivity \
    --es dev.lab.vpn.extra.SCENARIO <ENUM_NAME> \
    [--es dev.lab.vpn.extra.BOOTSTRAP_URL <url>] \
    --ez dev.lab.vpn.extra.AUTO_START true
  ```

  (`WEAK_CONFIG` nhận `http://config.lab.test:8080/bad.ovpn`, `TUNNEL_HIJACK`
  nhận `http://config.lab.test:8080/vpn-config`.)
- Không có `--device`: script in các bước bấm tay trên máy và chờ
  "nhấn Enter khi xong".
- Khi kết thúc: dừng `tcpdump`, copy các log trong `/tmp/vpn-lab/` vào thư mục
  evidence (log không tồn tại chỉ cảnh báo, không lỗi), in danh sách file.
- Với `kill-switch`: script nhắc chạy `./server/run_proxy.sh stop` giữa demo.

Hướng dẫn nhanh theo scenario:

- **baseline / cloud / dns-leak / unencrypted-tunnel**: khởi động đủ
  `network.sh up`, `generate_certs.sh`, `run_server.sh start`,
  `run_proxy.sh start`; chạy `demo.sh` rồi bấm các nút trong `victim-lab`
  (Baseline/Ads/Secure; riêng `dns-leak` bấm "DNS resolve").
- **kill-switch**: chạy như trên, khi đang demo chạy
  `./server/run_proxy.sh stop`; sau demo bật lại `./server/run_proxy.sh start`.
- **weak-config**: chỉ cần `run_server.sh start`; bấm START TUNNEL, app tải
  `/bad.ovpn` và in report `OvpnAudit` trong log; đối chiếu `vpn-lab-server.log`.
- **tracking**: cần `run_server.sh start`; ngay sau khi tunnel bật, app POST
  tới `http://track.lab.test:8080/track` ngoài tunnel; xem body JSON trong
  `wlan0.pcap` và `[labserver] /track <- ...` trong `vpn-lab-server.log`.
- **tunnel-hijack**: chạy `LAB_HIJACK=1 ./server/run_proxy.sh start` và
  `./server/run_proxy.sh attacker-start`; chạy `demo.sh tunnel-hijack`; app tải
  `/vpn-config` **qua SOCKS5 proxy `10.42.0.1:1080`** (để addon `LAB_HIJACK=1`
  chặn được và sửa), nhận `server: attacker.lab.test`, kết nối `10.42.0.98:1080`;
  bằng chứng: app log hiển thị `config -> attacker.lab.test:1080`, connection
  xuất hiện trong `vpn-lab-attacker-proxy.log`, và `wlan0.pcap`.
- **obfuscated**: chạy thêm `./server/run_tls.sh start`; chạy
  `demo.sh obfuscated`; so sánh pcap bằng:

  ```bash
  ./server/detect.sh evidence/baseline/wlan0.pcap evidence/obfuscated/wlan0.pcap
  ```

### 4.4. Phân tích pcap bằng `detect.sh`

```bash
./server/detect.sh <plain.pcap> <obfuscated.pcap>
```

Với mỗi pcap, script dùng `tshark` kiểm tra 4 dấu hiệu và in verdict
`DETECTED`/`NOT-FOUND` (kết luận chung `PASS`/`NOT-FOUND`):

1. Cổng SOCKS chuẩn: `tcp.port==1080` (verdict "well-known SOCKS port").
2. Chữ ký SOCKS5: số packet khớp display filter `socks`.
3. Tên miền chứa `vpn`: `dns.qry.name` hoặc `tls.handshake.extensions_server_name`.
4. TLS + SNI: `tls.handshake.extensions_server_name == "cdn.lab.test"`.

Nếu có `ndpiReader` trong PATH, script chạy thêm `ndpiReader -i <pcap>` và in
kết quả classification; nếu thiếu, script in cảnh báo và tiếp tục với `tshark`.
Nếu thiếu `tshark`, script in hướng dẫn cài đặt và dừng.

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
