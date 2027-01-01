[![Featured on Chợ Dev](https://chodev.pro/api/badges/web?theme=light)](https://chodev.pro/p/web?utm_source=chodev_badge&utm_medium=readme&utm_campaign=featured_on_chodev&ref=badge-web)

# KING CHEATS — Website Protection

Bộ công cụ phòng thủ website gồm **Anti-DDoS Guard** và **Human Shield**. Trọng tâm là giảm tải L7 tại ứng dụng, quan sát tình trạng L4 trên Linux, giới hạn tài nguyên và xác minh phiên truy cập. Có thêm hai module C++17 dạng primitive để tích hợp vào hệ thống riêng.

> **Giới hạn quan trọng:** mã chạy trên origin không thể cứu đường truyền đã bị nghẽn trước khi packet tới máy chủ. Volumetric L3/L4 cần CDN/ISP/hosting có năng lực scrubbing, ACL ở edge và firewall/kernel. Không có cam kết chống được mọi DDoS; hãy triển khai theo nhiều lớp.

## Repository

```text
Web/
├── Antiddos.py       # Python ASGI Anti-DDoS Guard
├── Check human.py    # Python ASGI Human Shield
├── Antiddos.cpp      # C++17 L7 policy primitives
├── Check human.cpp   # C++17 verification primitives
├── deploy/
│   ├── nginx-guard.conf                 # Nginx L7/TLS baseline
│   ├── nftables-mano-guard.example.nft # Linux L3/L4 example
│   ├── windows-firewall-audit.ps1       # Windows read-only audit
│   └── osi-hardening.md                 # L3–L7 deployment guide
└── README.md
```

## 1. Anti-DDoS Guard — `Antiddos.py`

### L7 — lớp được xử lý trực tiếp trong ứng dụng

- Giới hạn request toàn cục, theo IP và theo path bằng token bucket.
- Giới hạn request đồng thời, kích thước body, URL, query, số header và thời gian đọc body.
- Phát hiện request có dấu hiệu HTTP request smuggling như kết hợp Transfer-Encoding và Content-Length hoặc Content-Length mâu thuẫn.
- Giảm cache-busting/query variation, flood vào endpoint nhạy cảm và request tới đường dẫn quản trị/tài nguyên nhạy cảm.
- WAF-lite kiểm tra một số dấu hiệu traversal, SQL injection, XSS, SSRF và command injection; đây không phải WAF chuyên dụng.
- Chế độ Under-Attack, audit log, metrics, blocklist IPv4/IPv6 và quản lý ban/unban.
- Giới hạn số bucket của rate limiter để giảm nguy cơ cạn RAM khi có nhiều IP hoặc key khác nhau.

Các biện pháp này giúp giảm HTTP/HTTPS GET/POST flood, một phần cache-busting, bot/probe, và request logic/quota abuse ở mức request. Slowloris/slow POST được giảm thiểu một phần nhờ giới hạn thời gian đọc body và giới hạn kết nối/request; timeout và connection limits ở reverse proxy vẫn rất quan trọng.

### L4 — quan sát tại host và chặn theo IP

- Đọc trạng thái TCP từ `/proc/net/tcp` và `tcp6`, theo dõi SYN-RECV, ESTABLISHED, TIME-WAIT, CLOSE-WAIT và FIN-WAIT.
- Theo dõi socket UDP, conntrack, ListenOverflows/ListenDrops, softnet drops và chỉ báo ICMP.
- Phát hiện dấu hiệu tăng bất thường của SYN, kết nối, UDP socket và port scanning.
- Có thể dùng ipset/nftables để áp dụng IP ban khi hệ thống hỗ trợ và được cấp quyền phù hợp.

**Không được hiểu nhầm các chỉ số socket là packet-level detector.** ACK/RST/FIN/PSH-ACK flood, SYN-ACK flood, fragmentation/Teardrop, GRE/IPsec, QUIC Initial và reflection/amplification (DNS, NTP, Memcached, Redis, MongoDB, Elasticsearch, SSDP/UPnP/WSD, SNMP, CLDAP, CoAP, QUIC) cần telemetry/ACL ở network edge, firewall hoặc hệ thống scrubbing. Module hiện tại không giải mã hay phân tích đầy đủ từng packet/protocol này và không tự hấp thụ được lưu lượng volumetric.

## 2. Human Shield — `Check human.py`

- Proof-of-Work SHA-256 có độ khó điều chỉnh và tăng khi hệ thống ở Under-Attack.
- CAPTCHA hình ảnh, có phép toán dự phòng; giới hạn số lần thử.
- Session ngắn hạn, gắn với IP và User-Agent.
- Cookie xác minh có HMAC-SHA256, HttpOnly, SameSite và Secure theo cấu hình.
- Rate limit cho challenge/submit, honeypot và kiểm tra tín hiệu trình duyệt.
- Body JSON có giới hạn kích thước và deadline đọc tổng thể; session store có giới hạn dung lượng.

Human Shield là lớp xác minh bổ sung cho HTTP. Không dùng browser fingerprint hoặc telemetry làm bằng chứng duy nhất để kết luận người dùng là bot; thiết bị hỗ trợ, trình duyệt riêng tư và mạng di động có thể tạo false positive.

## 3. C++ modules

### `Antiddos.cpp`

C++17 policy primitives gồm token bucket có giới hạn số key và L7 request policy cơ bản: method, URL, header count, body size, message-length ambiguity, global/IP/path rate limit. Đây là thư viện lõi để tích hợp; **chưa phải reverse proxy, packet filter hay bản port đầy đủ của Python**.

### `Check human.cpp`

C++17 primitives cho rate limit, session store giới hạn dung lượng, SHA-256 Proof-of-Work và HMAC-SHA256 cookie signing/verification. Cần OpenSSL. Phần gọi HTTP, CAPTCHA UI, cookie expiry/IP/UA policy và tích hợp web server do ứng dụng chủ quản đảm nhiệm.

## 4. Phạm vi giao thức / abuse

| Loại lưu lượng hoặc abuse | Lớp xử lý phù hợp |
|---|---|
| UDP, TCP SYN/SYN-ACK, ACK/RST/FIN/PSH-ACK | Edge firewall, SYN protection, kernel telemetry; Python monitor chỉ quan sát một số trạng thái socket |
| GRE/IPsec, fragmentation/Teardrop | Network firewall/edge; không được phân tích đầy đủ bởi ASGI middleware |
| QUIC/HTTP/3 flood, HTTP/2 Rapid Reset/stream abuse | CDN hoặc reverse proxy hỗ trợ HTTP/2/3; giới hạn stream/concurrency tại proxy |
| DNS query/NXDOMAIN/Water Torture/random-QNAME | DNS authoritative/recursive provider, DNS firewall và rate limiting chuyên dụng |
| Reflection/amplification | Chặn dịch vụ UDP không cần thiết, anti-spoofing BCP38 ở upstream và scrubbing |
| HTTP GET/POST, cache-busting, endpoint abuse | L7 rate limit, cache policy, WAF, quota và application controls |
| Slowloris/slow POST | Proxy read/header/body timeout, connection caps và body deadline |
| WebSocket/SSE/gRPC/GraphQL | Giới hạn connection, stream, message size, query depth/complexity, concurrency và quota ở gateway/app |
| SIP/VoIP, game UDP/query, VPN, MQTT | Gateway/protocol-aware firewall và rate limit riêng cho từng dịch vụ |

Không phải mọi giao thức đều đi qua HTTP middleware. Với WebSocket, SSE, gRPC, GraphQL, DNS, SIP, game UDP, VPN và MQTT, cần cấu hình gateway/service tương ứng; không nên coi việc thêm regex WAF là đủ.

## 5. Cài đặt

### Python

Yêu cầu Python 3.10+. Linux được khuyến nghị cho phần giám sát L4 và tích hợp kernel. Tạo môi trường ảo:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install fastapi uvicorn pillow
```

Pillow là tùy chọn cho CAPTCHA hình ảnh. Cần cài thêm dependency nếu ứng dụng tích hợp có import khác. Trên Windows, kích hoạt bằng `.venv\\Scripts\\activate`.

### C++

Yêu cầu compiler hỗ trợ C++17. `Check human.cpp` cần OpenSSL development headers/libraries.

```bash
g++ -std=c++17 -O2 -c Antiddos.cpp -o Antiddos.o
g++ -std=c++17 -O2 -c "Check human.cpp" -o CheckHuman.o
# Check human.cpp cần thêm -lcrypto khi liên kết executable:
g++ -std=c++17 -O2 your_app.cpp "Check human.cpp" -lcrypto -o your_app
```

Các file C++ là module lõi để tích hợp, không tự mở cổng HTTP và không tự cấu hình firewall.

## 6. Triển khai an toàn

1. Đặt CDN/reverse proxy có bảo vệ DDoS ở trước origin; chỉ cho phép origin nhận traffic từ proxy tin cậy.
2. Chỉ bật trust proxy khi khai báo chính xác CIDR của proxy. Không tin `X-Forwarded-For` từ client Internet.
3. Đặt timeout, header/body size, connection limit, HTTP/2 stream limit và HTTP/3 policy tại reverse proxy.
4. Chỉ bật ipset/nftables khi hiểu rõ rule và có quyền quản trị phù hợp; tránh tự động ban theo một chỉ số đơn lẻ.
5. Dùng secret ngẫu nhiên dài, không commit secret hoặc file banlist.
6. Chạy staging trước, theo dõi metrics/false positive và chuẩn bị cách rollback.
7. Với DNS, SIP, MQTT, VPN, game UDP và các dịch vụ không phải HTTP, cấu hình bảo vệ tại chính gateway/service đó.

## 7. Những gì dự án không cam kết

- Không thay thế CDN/ISP scrubbing hoặc bảo vệ volumetric ở upstream.
- Không bảo đảm nhận diện chính xác mọi bot hoặc mọi biến thể DDoS.
- Không phân tích đầy đủ packet flags, fragment, GRE/IPsec, QUIC hay giao thức UDP chuyên biệt ở tầng packet.
- Không phải WAF chuyên dụng; regex có thể có false positive/false negative.
- Trạng thái trong RAM không tự đồng bộ giữa nhiều worker/máy chủ; production nhiều node cần shared store hoặc edge enforcement.
- C++ files hiện là primitives tích hợp, không phải server hoàn chỉnh và chưa parity với toàn bộ Python.

**Khuyến nghị:** ưu tiên edge scrubbing + firewall/kernel controls cho L3/L4, reverse proxy limits cho HTTP/2/3 và slow clients, sau đó mới dùng Python/C++ application policy cho L7 và xác minh người dùng.


## 8. Deployment examples for layered L3–L7 protection

The deploy directory adds:
- [Nginx defensive baseline](deploy/nginx-guard.conf): request rate/connection limits, body/header timeouts, and TLS policy notes. Tune the sample values before production.
- [Linux nftables example](deploy/nftables-mano-guard.example.nft): conservative, opt-in L3/L4 host filtering example. It does not flush rules or change the base-chain policy; the administrator must connect its chain to the existing input chain after reviewing the host ruleset.
- [Windows Firewall audit](deploy/windows-firewall-audit.ps1): read-only report of firewall profiles, listening TCP ports, and enabled inbound allow rules; it does not change firewall settings.
- [OSI L3–L7 hardening guide](deploy/osi-hardening.md): edge ACL and scrubbing, transport protections, session controls, TLS termination, application controls, rollout and validation.

These are deployment templates and guidance, not an automatically installed firewall. L3 and volumetric L4 enforcement must happen upstream or at the network edge; the Python monitor cannot replace packet-level filtering. TLS/L6 controls belong at a maintained TLS terminator. Review and test all settings in staging before applying them to a live service.


## 9. Platform support and CI

The repository is source code and deployment templates for other operators to run on their own infrastructure; the project author does not need to operate a central server.

- **Linux:** Python ASGI modules, Nginx example, and optional nftables host-filtering template. Kernel/edge visibility depends on privileges and platform support.
- **Windows:** Python/C++ modules can be integrated by the operator; the PowerShell helper is audit-only and does not modify firewall policy.
- **macOS/Termux:** application-layer Python components may run where dependencies are supported; Linux /proc, ipset, and nftables monitoring/enforcement are not portable to these environments.
- **C++:** C++17 policy primitives; Check human.cpp additionally requires OpenSSL.

## 10. Gắn vào website FastAPI

Đây là cách tích hợp nhanh cho website ASGI/FastAPI đang chạy trên máy chủ của bạn:

1. Tải `Antiddos.py` vào thư mục dự án website.
2. Cài thư viện: `python -m pip install fastapi uvicorn`.
3. Tạo file `main.py`:

```python
from fastapi import FastAPI
from Antiddos import L4Config, L7Config, create_antiddos_app

site = FastAPI()

@site.get("/")
async def home():
    return {"message": "Website is running"}

app, monitor = create_antiddos_app(site, L4Config(), L7Config())
monitor.start()
```

4. Chạy website: `uvicorn main:app --host 127.0.0.1 --port 8000`.
5. Đặt Nginx hoặc reverse proxy có bảo vệ DDoS phía trước website; cấu hình proxy và giới hạn kết nối phù hợp.

Trong ví dụ này, website gốc được mount tại đường dẫn `/app` (ví dụ `/app/`). Hãy kiểm tra route trước khi đưa vào production. Chỉ bật tin cậy proxy header khi đã khai báo đúng proxy tin cậy. Không chạy tiến trình monitor nhiều lần trong cùng một worker. Các tính năng firewall/kernel cần Linux và quyền phù hợp; middleware không thay thế bảo vệ L3/L4 ở upstream.
