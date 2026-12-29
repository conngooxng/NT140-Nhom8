---
documentclass: extarticle
geometry: margin=2cm
mainfont: "Aptos"
fontsize: 12pt
---

# Hướng dẫn tự chạy các kịch bản demo (thủ công với Wireshark)

Tài liệu này hướng dẫn **tự tay chạy từng kịch bản** của VPN-Lab mà không dùng
script tự động: mọi thao tác bắt gói và kiểm chứng đều làm trong **Wireshark**
(GUI). Các bước dựng mạng/dịch vụ vẫn dùng các script trong `server/`.

Kịch bản tương ứng các finding của bài báo 2016 (Ikram et al., IMC 2016) và
MVPNalyzer (NDSS 2026); xem bảng tổng quan trong `README.md` §3.

---

## 1. Chuẩn bị một lần

### 1.1. Cài gói và cấp quyền bắt gói cho Wireshark

```bash
sudo apt-get install hostapd dnsmasq mitmproxy python3 openssl wireshark
# Cho phép user thường bắt gói bằng dumpcap (engine bắt gói của Wireshark):
sudo dpkg-reconfigure wireshark-common     # chọn "Yes"
sudo usermod -aG wireshark "$USER"        # sau đó ĐĂNG XUẤT và ĐĂNG NHẬP LẠI
```

- Nếu máy chạy AP không có GUI (headless): cài `wireshark-common` trên máy AP
  (có `dumpcap`) rồi dùng tính năng **SSH remote capture** của Wireshark ở máy
  có GUI (xem §1.6, cách B). User SSH trên máy AP cũng phải thuộc nhóm
  `wireshark`.
- Kiểm tra nhanh quyền: chạy `wireshark` rồi xem danh sách interface trong
  **Capture → Options** có hiện `wlan0` (interface AP) hay không.

### 1.2. Build và cài hai app Android

```bash
(cd vpn-lab && ./gradlew assembleDebug)
adb install -r vpn-lab/app/build/outputs/apk/debug/app-debug.apk
(cd victim-lab && ./gradlew assembleDebug)
adb install -r victim-lab/app/build/outputs/apk/debug/app-debug.apk
```

### 1.3. Dựng AP, DNS, labserver và proxy

```bash
sudo ./server/network.sh up            # AP VPN-LAB (mặc định wlan0):
                                       #   10.42.0.1 gateway, 10.42.0.2 DNS,
                                       #   10.42.0.99 partner, 10.42.0.98 attacker
./server/generate_certs.sh             # mitmproxy CA + cert secure.lab.test, cdn.lab.test
./server/run_server.sh start           # labserver HTTP :8080 / HTTPS :8443
./server/run_proxy.sh start            # mitmproxy SOCKS5 10.42.0.1:1080
```

### 1.4. Cài CA mitmproxy vào điện thoại (bắt buộc cho HTTPS)

App `victim-lab` chỉ tin CA **user** cho `secure.lab.test`
(`network_security_config.xml`), mà chứng chỉ HTTPS khi qua tunnel do mitmproxy
ký bằng CA lab. Không cài CA → Android báo `SSLHandshakeException`
("Trust anchor for certification path not found") khi bấm **Secure**.

```bash
adb push server/certs/mitm/mitmproxy-ca-cert.cer /sdcard/Download/
```

Trên điện thoại: **Cài đặt → tìm "cài đặt chứng chỉ"** (ColorOS/Android 14:
*Mật khẩu & bảo mật → Mã hóa & thông tin xác thực → Cài đặt chứng chỉ →
Chứng chỉ CA*) → chọn file `mitmproxy-ca-cert.cer` vừa push (có thể yêu cầu
khóa màn hình) → đặt tên `vpn-lab mitm`.

> **Lưu ý:** CA chỉ được sinh lại khi `server/certs/mitm/` bị xóa/xây lại
> (lần sinh lại gần nhất: 11:02 ngày 29/12). Khi `generate_certs.sh` chỉ tái
> ký leaf thì CA giữ nguyên. Nếu CA thay đổi, chứng chỉ đã cài trên điện thoại
> hết hiệu lực — cài lại file theo đúng trình tự trên, nếu không `/secure` lại
> báo `SSLHandshakeException`. Fingerprint SHA-256 của CA hiện tại:
> `B7:DA:91:BA:0C:3E:24:AA:D4:C9:87:20:9F:EC:0F:71:86:F2:56:7B:EB:CC:BB:9B:0D:A0:A1:32:E1:03:9B:AC`
> (kiểm tra trong *Cài đặt → Chứng chỉ tin cậy → tab User*).

Dịch vụ bổ sung theo kịch bản (bật khi cần, nhớ dọn ở bước cuối mỗi kịch bản):

```bash
# OBFUSCATED: TLS wrapper cdn.lab.test:4433 -> mitmproxy 127.0.0.1:1080
./server/run_tls.sh start

# TUNNEL_HIJACK: proxy bật rewrite /vpn-config + rogue proxy trên 10.42.0.98
./server/run_proxy.sh stop
LAB_HIJACK=1 ./server/run_proxy.sh start
./server/run_proxy.sh attacker-start
```

Kiểm tra dịch vụ đang chạy:

```bash
./server/run_server.sh status
./server/run_proxy.sh status
./server/run_tls.sh status
```

### 1.5. Điện thoại

- Kết nối Wi-Fi **VPN-LAB** (mật khẩu `labpass12345`).
- **Tắt 4G/5G** và tắt **Private DNS** (DNS riêng tư) trên điện thoại.
- Lần đầu mở `vpn-lab`, cấp quyền VPN bằng tay khi Android hiện hộp thoại
  *"Connection request"*.
- Mở sẵn `vpn-lab` và `victim-lab`.

### 1.6. Bắt gói bằng Wireshark

Chọn một trong hai cách (kết quả như nhau):

- **Cách A — Wireshark chạy trên chính máy AP (có GUI):**
  1. Mở Wireshark → trong danh sách interface chọn `wlan0` (interface của AP;
     nếu bạn chạy `network.sh up <iface>` thì chọn iface đó) → nhấn **Start**
     (nút vây xanh).
  2. Làm demo (bấm trên điện thoại…).
  3. Nhấn nút đỏ **Stop capturing** → **File → Save As…** →
     `/tmp/demo-evidence/<scenario>/<scenario>.pcapng`.

- **Cách B — máy AP headless, Wireshark chạy ở laptop (SSH remote capture):**
  1. Trên máy AP: cài `wireshark-common` (cung cấp `dumpcap`) và thêm user vào
     nhóm `wireshark` (như §1.1) để `dumpcap` chạy được không cần root.
  2. Trên laptop: mở Wireshark → **Capture → Options** → mục *SSH remote
     capture* (hoặc bấm dấu **+** để thêm interface) → điền:
     - SSH server: `<user>@<ip-máy-AP>`, port `22`, xác thực password/key;
     - Remote interface: `wlan0`;
     - Remote capture command: `dumpcap -P -U -i wlan0 -w -`
       (nếu giao diện không có ô này thì để mặc định);

     → **Start** → làm demo → **Stop** → **File → Save As…** như Cách A.

- **Cách C — chỉ lưu file rồi mở sau:** với Cách A, bạn có thể **File → Save
  As…** trước khi bấm Start (hoặc dùng **File → Export Specified Packets…**
  sau khi dừng) để ghi vào `/tmp/demo-evidence/<scenario>/`.

Gợi ý thư mục bằng chứng (ngoài repo để không làm bẩn git):
`/tmp/demo-evidence/<scenario>/` chứa `<scenario>.pcapng` + ảnh chụp màn hình
log của app (nếu cần).

### 1.7. Mẹo thao tác trong Wireshark

- **Display filter** (thanh lọc phía trên): gõ filter rồi Enter, ví dụ
  `http.request.uri == "/baseline"`.
- **Follow TCP Stream**: chuột phải lên packet → **Follow → TCP Stream** → xem
  nội dung hai chiều (client → server màu đỏ, server → client màu xanh). Với
  lưu lượng bọc trong SOCKS5, chọn *Show data as* → **ASCII** để đọc phần HTTP
  nằm sau handshake SOCKS5 nhị phân.
- **Statistics → Conversations** (tab TCP): xem các cặp địa chỉ:port đang nói
  chuyện (ví dụ có/không có `10.42.0.1:1080`, `10.42.0.1:4433`,
  `10.42.0.98:1080`).
- **Edit → Find Packet** (Ctrl+F): tìm chuỗi marker trong *Packet bytes* /
  *Packet details* — ví dụ `VPNLAB-`, `lab.test`, `adid`, `attacker`.
- Lưu ý: các app dùng marker header `X-VPNLab-Scenario`, `X-VPNLab-Client` và
  marker body `VPNLAB-BASELINE`, `VPNLAB-SECURE`… để đối chiếu nhanh.

### 1.8. Xem log phía server (bằng chứng bổ trợ)

Các log nằm ở `/tmp/vpn-lab/` — mở bằng trình soạn thảo hoặc `tail -f`:

| File | Nội dung |
|---|---|
| `vpn-lab-dnsmasq.log` | truy vấn DNS (dnsmasq `log-queries`) |
| `vpn-lab-server.log` | request tới labserver, dòng `[labserver] /track <- ...` |
| `vpn-lab-proxy.log` | log mitmproxy (SOCKS5) |
| `vpn-lab-attacker-proxy.log` | log rogue proxy (dòng `[attacker] <host><path>`) |
| `vpn-lab-tls.log` | log TLS wrapper `cdn.lab.test:4433` |

---

## 2. Quy trình chung cho mỗi kịch bản (5 bước)

0. **Kiểm tra dịch vụ** cần thiết đang chạy (xem §1.3 và bảng tra nhanh §4).
1. **Bắt gói:** trong Wireshark chọn `wlan0` → **Start** (Cách A hoặc B, §1.6).
   Nếu đã có capture cũ đang mở, dùng **Capture → Restart** hoặc tạo capture
   mới để file mỗi kịch bản tách riêng.
2. **Trên điện thoại:**
   - `vpn-lab`: chọn đúng scenario trong spinner (các ô proxy/DNS/bootstrap tự
     điền theo scenario) → bấm **START TUNNEL**;
   - `victim-lab`: bấm (các) nút traffic theo kịch bản:
     **Baseline** (GET `/baseline`), **Ads** (GET `/ads`), **Redirect**
     (GET `/redirect`), **Secure** (GET `/secure` HTTPS), **DNS resolve**.
3. **Quan sát trong Wireshark:** nhập **Display filter** của kịch bản → chọn
   packet → **Follow → TCP Stream** / **Statistics → Conversations** → đối
   chiếu "Dấu hiệu mong đợi".
4. **Dừng capture** (nút đỏ) → **File → Save As…** →
   `/tmp/demo-evidence/<scenario>/<scenario>.pcapng`.
5. **Dọn trạng thái riêng** của kịch bản (bảng từng mục §3) — ví dụ bật lại
   proxy thường, tắt TLS wrapper, tắt attacker — rồi mới sang kịch bản khác.
   Trên điện thoại bấm **STOP TUNNEL** (hoặc cứ chọn scenario mới rồi START sẽ
   thay tunnel cũ).

---

## 3. Từng kịch bản

### 3.1. `baseline` — `BASELINE` (nền tảng đối chứng)

- **Dịch vụ cần:** mặc định (`network.sh up`, `run_server.sh start`,
  `run_proxy.sh start`).
- **Điện thoại:** `vpn-lab` chọn **BASELINE** → **START TUNNEL**; `victim-lab`
  bấm **Baseline** (có thể bấm thêm Ads/Redirect/Secure).
- **Wireshark:**
  - Filter `http.request.uri == "/baseline"` → chọn packet → **Follow → TCP
    Stream**: thấy `GET /baseline HTTP/1.1`, `Host: http.lab.test:8080`,
    `X-VPNLab-Scenario: baseline` và body `VPNLAB-BASELINE`.
  - Filter `tcp.port == 1080` + **Statistics → Conversations** (tab TCP): thấy
    kết nối từ IP điện thoại (`10.42.0.x`) tới `10.42.0.1:1080` (SOCKS5).
- **Dấu hiệu mong đợi:** traffic của victim đi qua SOCKS5 `10.42.0.1:1080`,
  response chứa `VPNLAB-BASELINE`.
- **Dọn:** bấm STOP TUNNEL.

### 3.2. `cloud` — `CLOUD` (cloud VPN exit)

- **Dịch vụ cần:** mặc định.
- **Điện thoại:** chọn **CLOUD** → **START TUNNEL**; `victim-lab` bấm
  **Baseline** và/hoặc **Secure**.
- **Wireshark:**
  - Filter `tcp.port == 1080`, xem **Statistics → Conversations** (TCP): mọi
    kết nối của victim đều tới `10.42.0.1:1080`.
  - Với **Secure** (HTTPS): filter `tls` chỉ thấy TLS tới proxy (nội dung HTTPS
    nằm trong tunnel SOCKS5, không đọc được — đúng mô hình "tin tưởng nhà cung
    cấp VPN").
- **Dấu hiệu mong đợi:** toàn bộ traffic victim đi qua proxy `10.42.0.1:1080`.
- **Dọn:** bấm STOP TUNNEL.

### 3.3. `dns-leak` — `DNS_LEAK` (rò rỉ DNS)

- **Dịch vụ cần:** mặc định (dnsmasq đang chạy).
- **Điện thoại:** `vpn-lab` chọn **DNS_LEAK** → **START TUNNEL** (TUN chỉ route
  gateway `10.42.0.1/32`, không push DNS nên DNS thoát ra ngoài tunnel);
  `victim-lab` bấm **DNS resolve** (mặc định resolve `secure.lab.test`).
- **Wireshark:**
  - Filter `dns.qry.name contains "lab.test"` (hoặc
    `udp.port == 53 && ip.dst == 10.42.0.2`): thấy gói DNS query đi **trực
    tiếp** tới `10.42.0.2:53` (ngoài tunnel, không nằm trong kết nối `:1080`);
    mở packet details thấy `Queries → secure.lab.test`.
- **Log:** `tail -f /tmp/vpn-lab/vpn-lab-dnsmasq.log` xuất hiện dòng query
  `secure.lab.test`.
- **Dấu hiệu mong đợi:** DNS query của victim tới `10.42.0.2` nằm ngoài tunnel
  → kẻ nghe lén thấy được tên miền người dùng truy cập.
- **Dọn:** bấm STOP TUNNEL.

### 3.4. `unencrypted-tunnel` — `UNENCRYPTED_TUNNEL` (tunnel không mã hóa)

- **Dịch vụ cần:** mặc định.
- **Điện thoại:** chọn **UNENCRYPTED_TUNNEL** → **START TUNNEL**; `victim-lab`
  bấm **Baseline** (HTTP).
- **Wireshark:**
  - Filter `tcp.port == 1080` → chọn packet → **Follow → TCP Stream** (chọn
    *Show data as → ASCII*): thấy handshake SOCKS5 (`CONNECT
    http.lab.test:8080`) rồi đến nguyên văn `GET /baseline HTTP/1.1`,
    `Host: http.lab.test:8080`, body `VPNLAB-BASELINE` — **không có lớp mã hóa
    nào** giữa điện thoại và `10.42.0.1:1080`.
  - Hoặc filter `tcp contains "lab.test"` để thấy các packet chứa tên miền.
- **Dấu hiệu mong đợi:** đọc trực tiếp được HTTP/domain của victim trong pcap
  trên Wi-Fi (payload trần trong SOCKS5, không phải TLS).
- **Dọn:** bấm STOP TUNNEL.

### 3.5. `kill-switch` — `KILL_SWITCH` (rò rỉ khi tunnel sập)

- **Dịch vụ cần:** mặc định.
- **Điện thoại:** chọn **KILL_SWITCH** → **START TUNNEL**; `victim-lab` bấm
  **Baseline** → lúc này traffic qua proxy (`tcp.port == 1080` có kết nối).
- **Giữa demo:** trên máy AP chạy `./server/run_proxy.sh stop` (proxy chết →
  app có **watchdog**: trong ~5–10 s nó phát hiện proxy chết, hiện toast
  "proxy dead — TUN removed" và **tự gỡ TUN** — Android không bao giờ tự gỡ
  TUN; chính VPN app mới là bên gỡ, không có kill switch nào tự chạy).
- **Quan sát tiếp:** đợi toast xuất hiện (~6 s), rồi bấm lại **Baseline**
  trên `victim-lab` → request vẫn tới server nhưng đi **trực tiếp** tới
  `10.42.0.1:8080` (không qua `1080`; labserver log thấy source
  `10.42.0.193` — IP điện thoại — thay vì `10.42.0.1` của mitmproxy).
- **Wireshark:**
  - Trước: **Statistics → Conversations** có `10.42.0.1:1080`.
  - Sau: filter `http.request.uri == "/baseline"` thấy kết nối mới trực tiếp
    `10.42.0.1:8080`; filter `tcp.port == 1080` không có gói mới.
- **So sánh phòng thủ (tùy chọn):** bật Cài đặt Android → Mạng & Internet → VPN
  → `vpn-lab` → **Always-on VPN** + **Block connections without VPN**; lặp lại
  kịch bản → request bị chặn (Wireshark không thấy request mới tới server).
- **Dấu hiệu mong đợi:** khi proxy chết, traffic victim đi trực tiếp ra ngoài
  (rò rỉ) nếu không bật always-on VPN.
- **Dọn:** `./server/run_proxy.sh start`; tắt always-on VPN nếu đã bật; bấm
  STOP TUNNEL.

### 3.6. `weak-config` — `WEAK_CONFIG` (cấu hình VPN yếu)

- **Dịch vụ cần:** `network.sh up` + `run_server.sh start` (proxy nên chạy để
  tunnel mở bình thường).
- **Điện thoại:** chọn **WEAK_CONFIG** → **START TUNNEL**; app tự tải
  `http://config.lab.test:8080/bad.ovpn`, chạy `OvpnAudit` và in report trong
  log pane rồi mới mở tunnel. **Chụp màn hình log pane** làm bằng chứng (các
  dòng: `cipher none`, weak auth vì `auth-user-pass` không có `cert/key`,
  deprecated `comp-lzo`/`ns-cert-type`, thiếu `tls-auth`/`tls-crypt`, thiếu
  `verify-x509-name`/`remote-cert-tls`).
- **Wireshark:**
  - Filter `http.request.uri == "/bad.ovpn"` → **Follow → TCP Stream**: thấy
    `GET /bad.ovpn HTTP/1.1` cleartext tới `config.lab.test:8080` và toàn bộ
    nội dung file cấu hình (có `cipher none`, `comp-lzo`, …).
- **Log:** `vpn-lab-server.log` có dòng request `/bad.ovpn`.
- **Dấu hiệu mong đợi:** file cấu hình VPN được tải qua HTTP trần; report audit
  chỉ ra các thực hành yếu.
- **Dọn:** bấm STOP TUNNEL.

### 3.7. `tracking` — `TRACKING` (theo dõi người dùng)

- **Dịch vụ cần:** `network.sh up` + `run_server.sh start` (proxy nên chạy).
- **Điện thoại:** chọn **TRACKING** → **START TUNNEL**. Ngay khi tunnel lên,
  app tự POST JSON `{"adid": …, "make": …, "model": …, "osv": …, "api": …,
  "lang": …, "tz": …, "screen": …}` tới `http://track.lab.test:8080/track`
  (nếu máy không có Google Play Services/advertising_id thì thiếu key `adid`,
  vẫn gửi các thuộc tính khác).
- **Wireshark:**
  - Filter `http.request.method == "POST" && http.request.uri == "/track"` →
    chọn packet → **Follow → TCP Stream**: thấy nguyên văn JSON (chú ý `adid`,
  `make`, `model`, …).
  - Kiểm tra đích: lọc `ip.addr == 10.42.0.1 && tcp.port == 8080` — request đi
    **trực tiếp, không qua `1080`** (traffic của chính app VPN thoát ra ngoài
    tunnel).
- **Log:** `tail -f /tmp/vpn-lab/vpn-lab-server.log` thấy dòng
  `[labserver] /track <- {...}`.
- **Dấu hiệu mong đợi:** POST `/track` chứa AdID + thuộc tính thiết bị, nằm
  ngoài tunnel, bắt được nguyên văn trên Wi-Fi.
- **Dọn:** bấm STOP TUNNEL.

### 3.8. `tunnel-hijack` — `TUNNEL_HIJACK` (chiếm quyền điều khiển tunnel)

- **Dịch vụ cần:** network + server + proxy **có rewrite** + attacker:

  ```bash
  ./server/run_proxy.sh stop
  LAB_HIJACK=1 ./server/run_proxy.sh start
  ./server/run_proxy.sh attacker-start
  ```

- **Điện thoại:** chọn **TUNNEL_HIJACK** → **START TUNNEL**. App tải
  `http://config.lab.test:8080/vpn-config` **qua SOCKS5 proxy
  `10.42.0.1:1080`**; addon mitmproxy (`LAB_HIJACK=1`) sửa response từ
  `"vpn.lab.test"` thành `"attacker.lab.test"`; log pane của app hiện
  `config -> attacker.lab.test:1080` và tunnel kết nối tới `10.42.0.98:1080`.
  Sau đó bấm một nút traffic trên `victim-lab` (ví dụ **Baseline**) để thấy
  traffic đi qua attacker.
- **Wireshark:**
  - Filter `http.request.uri == "/vpn-config"` → **Follow → TCP Stream**: thấy
    request `GET /vpn-config HTTP/1.1` (qua SOCKS5) và response JSON có
    `"server": "attacker.lab.test"`.
  - Filter `ip.addr == 10.42.0.98` (hoặc
    `tcp.port == 1080 && ip.dst == 10.42.0.98`): thấy kết nối tunnel mới tới
    rogue proxy `10.42.0.98:1080`.
  - **Statistics → Conversations**: có cặp kết nối tới `10.42.0.98`.
- **Log:**
  - `tail -f /tmp/vpn-lab/vpn-lab-attacker-proxy.log`: xuất hiện các dòng
    `[attacker] <host><path>` khi victim bấm traffic (kèm header
    `X-VPNLab-Attacker: 1` trong flow).
  - `vpn-lab-proxy.log` ghi flow `/vpn-config` đã bị rewrite.
- **Dấu hiệu mong đợi:** app nhận `server: attacker.lab.test`, tunnel đi qua
  `10.42.0.98:1080`; nếu attacker log rỗng nghĩa là quên `LAB_HIJACK=1` hoặc
  quên `attacker-start`.
- **Dọn:**

  ```bash
  ./server/run_proxy.sh attacker-stop
  ./server/run_proxy.sh stop
  ./server/run_proxy.sh start        # trả proxy thường
  ```

  rồi bấm STOP TUNNEL trên điện thoại.

### 3.9. `obfuscated` — `OBFUSCATED` (che giấu traffic)

- **Dịch vụ cần:** network + server + proxy + **TLS wrapper**:

  ```bash
  ./server/run_tls.sh start          # TLS cdn.lab.test:4433 -> mitmproxy 127.0.0.1:1080
  ```

- **Điện thoại:** chọn **OBFUSCATED** → **START TUNNEL** (app dùng proxy nội bộ
  `127.0.0.1:1081` → TLS SNI `cdn.lab.test` tới `cdn.lab.test:4433` → TLS
  wrapper → mitmproxy `127.0.0.1:1080`); `victim-lab` bấm **Baseline** (và/hoặc
  **Secure**).
- **Wireshark:**
  - Filter `tls.handshake.extensions_server_name == "cdn.lab.test"`: thấy
    ClientHello với SNI `cdn.lab.test` gửi tới `10.42.0.1:4433`.
  - Filter `tcp.port == 1080 || socks`: **không có kết quả** — SOCKS5 bị bọc
    trong TLS nên không lộ cổng chuẩn lẫn chữ ký giao thức.
  - **Statistics → Conversations**: chỉ thấy TLS tới `10.42.0.1:4433`.
- **So sánh với `baseline`:** mở hai file capture (2 cửa sổ Wireshark:
  `baseline.pcapng` và `obfuscated.pcapng`), áp cùng bộ lọc:
  1. `tcp.port == 1080` — baseline có, obfuscated không;
  2. `socks` — baseline có, obfuscated không;
  3. `tls.handshake.extensions_server_name == "cdn.lab.test"` — chỉ obfuscated
     có;
  4. `dns.qry.name contains "vpn"` / `tls.handshake.extensions_server_name
     contains "vpn"` — đối chiếu tên miền lộ chữ "vpn".
- **Log:** `/tmp/vpn-lab/vpn-lab-tls.log`; `vpn-lab-proxy.log` ghi kết nối tới
  từ `127.0.0.1`.
- **Dấu hiệu mong đợi:** capture obfuscated chỉ thấy TLS tới `cdn.lab.test:4433`
  (SNI `cdn.lab.test`), không thấy SOCKS5/port `1080` như capture baseline.
- **Dọn:** `./server/run_tls.sh stop`; bấm STOP TUNNEL.

---

## 4. Bảng tra nhanh

| Kịch bản | Scenario trong app | Dịch vụ cần | Thao tác trên điện thoại | Filter Wireshark chính |
|---|---|---|---|---|
| baseline | `BASELINE` | mặc định | START; victim: Baseline | `http.request.uri == "/baseline"`, `tcp.port == 1080` |
| cloud | `CLOUD` | mặc định | START; victim: Baseline/Secure | `tcp.port == 1080` + Conversations |
| dns-leak | `DNS_LEAK` | mặc định | START; victim: DNS resolve | `dns.qry.name contains "lab.test"` |
| unencrypted-tunnel | `UNENCRYPTED_TUNNEL` | mặc định | START; victim: Baseline | `tcp.port == 1080` + Follow TCP Stream |
| kill-switch | `KILL_SWITCH` | mặc định → `run_proxy.sh stop` giữa demo | START; victim: Baseline (trước & sau khi stop) | `tcp.port == 1080` trước, `http.request.uri == "/baseline"` sau |
| weak-config | `WEAK_CONFIG` | server | START (app tự tải `/bad.ovpn`) | `http.request.uri == "/bad.ovpn"` |
| tracking | `TRACKING` | server | START (app tự POST `/track`) | `http.request.uri == "/track"` |
| tunnel-hijack | `TUNNEL_HIJACK` | `LAB_HIJACK=1` proxy + `attacker-start` | START; victim: Baseline | `http.request.uri == "/vpn-config"`, `ip.addr == 10.42.0.98` |
| obfuscated | `OBFUSCATED` | `run_tls.sh start` | START; victim: Baseline/Secure | `tls.handshake.extensions_server_name == "cdn.lab.test"` |

Ghi chú: "mặc định" = `network.sh up` + `generate_certs.sh` +
`run_server.sh start` + `run_proxy.sh start`. Mọi kịch bản đều cần
`network.sh up` trước.

---

## 5. Lỗi thường gặp

- **Log `vpn-lab-proxy.log` có `Unsupported SOCKS5 request: b'\x05\x03…'`:**
  dấu hiệu CŨ (đã sửa): mitmproxy chỉ hỗ trợ SOCKS5 CONNECT, tun2socks còn cần
  UDP ASSOCIATE cho DNS. Hiện tại `run_proxy.sh` đã đặt `socks5_front.py` ở
  `10.42.0.1:1080` (CONNECT chain qua mitmproxy, UDP relay trực tiếp). Nếu vẫn
  thấy dòng này nghĩa là proxy đang chạy bằng mitmdump trần trên `:1080` —
  chạy lại `./server/run_proxy.sh stop && ./server/run_proxy.sh start` và kiểm
  tra `vpn-lab-socks-front.log`.
- **Muốn capture sạch, không có `VPNLAB-INJECTED`:** `LAB_NOINJECT=1
  ./server/run_proxy.sh start` (tắt inject JS của addon; vẫn giữ block
  quảng cáo/redirect rewrite/header `X-VPNLab`, nên bằng chứng MITM trong
  capture vẫn còn). Restart proxy để áp dụng.
- **`/secure` (HTTPS) báo `SSLHandshakeException`:** điện thoại chưa cài CA
  mitmproxy, hoặc CA trên máy đã bị sinh lại (chỉ xảy ra khi `certs/mitm/` bị
  xóa) làm CA cũ trên điện thoại hết hiệu lực — cài lại theo §1.4. Đúng theo
  thiết kế:
  bằng chứng của kịch bản chính là mitmproxy **chặn và ký lại TLS**; không có
  CA lab thì client từ chối chain. Nếu Wireshark thấy handshake TLS kết thúc
  bằng Alert ngay sau ClientHello cũng là dấu hiệu này.
- **Wireshark không hiện interface / không bắt được gói:** user chưa thuộc nhóm
  `wireshark` (chạy lại `sudo dpkg-reconfigure wireshark-common` +
  `usermod -aG wireshark "$USER"` rồi **đăng xuất/đăng nhập lại**); hoặc chưa
  chạy `sudo ./server/network.sh up`; hoặc đang chọn sai interface (mặc định là
  `wlan0`).
- **SSH remote capture lỗi:** máy AP chưa cài `wireshark-common` (không có
  `dumpcap`), user SSH chưa thuộc nhóm `wireshark`, hoặc sai host/key; kiểm tra
  bằng cách SSH vào máy AP chạy thử `dumpcap -D`.
- **App báo "tunnel start failed":** lần đầu chưa cấp quyền VPN (hộp thoại
  *Connection request*); hoặc port `1081` đang bận; hoặc proxy `10.42.0.1:1080`
  chưa chạy (với `TUNNEL_HIJACK` phải là proxy bật `LAB_HIJACK=1` + attacker
  đang chạy). Chain proxy đầy đủ là: `10.42.0.1:1080` (socks5_front) →
  `127.0.0.1:1080` (mitmdump); kiểm tra cả hai bằng
  `./server/run_proxy.sh status`.
- **Bấm trên điện thoại mà Wireshark không có traffic mới:** quên bấm **START
  TUNNEL**; chọn nhầm scenario; điện thoại vẫn bật 4G/5G hoặc Private DNS;
  đang lọc sẵn một display filter không khớp (bấm Clear filter hoặc Ctrl+/).
- **`tracking` không thấy POST `/track`:** server chưa chạy
  (`./server/run_server.sh status`); đợi 1–2 giây sau START TUNNEL; lọc đúng
  `http.request.uri == "/track"` (nhớ `http.request.method == "POST"` nếu có
  nhiều flow).
- **`tunnel-hijack` không có attacker log:** quên `LAB_HIJACK=1` khi start
  proxy (phải `run_proxy.sh stop` trước rồi `LAB_HIJACK=1 ./server/run_proxy.sh
  start`), quên `./server/run_proxy.sh attacker-start`, hoặc app không fetch
  được `/vpn-config` (xem log pane trong app); kiểm tra
  `/tmp/vpn-lab/vpn-lab-attacker-proxy.log` có dòng `[attacker]` không.
- **`tunnel-hijack` báo `FAILED: proxy SOCKS5 connect failed (REP=4)`:** proxy
  không kết nối được tới `config.lab.test:8080`. Nguyên nhân thường gặp: máy
  AP chưa chạy `network.sh up` (dnsmasq chết → không máy nào resolve được tên
  lab.test), hoặc `run_server.sh` chưa chạy (không ai nghe 8080). Bật đủ hai
  dịch vụ rồi thử lại; log `/tmp/vpn-lab/vpn-lab-proxy.log` sẽ hiện
  `error establishing server connection` khi nguyên nhân là DNS, hoặc không có
  dòng `server connect` nào khi labserver chết.
- **`obfuscated` không ra kết quả:** quên `./server/run_tls.sh start`; xem
  `/tmp/vpn-lab/vpn-lab-tls.log`. Nếu app báo lỗi tunnel: kiểm tra proxy gốc
  `127.0.0.1:1080` còn sống.
- **`kill-switch` bấm lại ngay mà chưa thấy gì sau khi stop proxy:** đợi vài
  giây — watchdog của app cần ~5–10 s để phát hiện proxy chết rồi mới tự gỡ
  TUN (xem toast trên app / logcat `LabVpnService`); sau đó request đi trực
  tiếp là đúng kịch bản. Chỉ khi proxy đã sống lại (`./server/run_proxy.sh
  start`) mà vẫn không được thì START TUNNEL lại.
- **Port bận khi start service:** xem `./server/run_server.sh status`,
  `./server/run_proxy.sh status`, `./server/run_tls.sh status`; dừng tiến trình
  cũ trước khi start lại.

---

## 6. Teardown cuối buổi

```bash
./server/run_proxy.sh attacker-stop     # nếu đã bật attacker
./server/run_tls.sh stop                # nếu đã bật TLS wrapper
./server/run_proxy.sh stop
./server/run_server.sh stop
sudo ./server/network.sh cleanup        # dừng dnsmasq/hostapd, gỡ IP + iptables,
                                        # kiểm tra port 1080/8080/8443 đã giải phóng
```

Trên điện thoại: bấm **STOP TUNNEL** trong `vpn-lab`; tắt always-on VPN nếu đã
bật; có thể kết nối lại Wi-Fi khác/4G như bình thường sau khi AP tắt.
