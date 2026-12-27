[![Featured on Chợ Dev](https://chodev.pro/api/badges/web?theme=light)](https://chodev.pro/p/web?utm_source=chodev_badge&utm_medium=readme&utm_campaign=featured_on_chodev&ref=badge-web)

KING CHEATS — Website Protection

Hệ thống bảo vệ website bằng Python, kết hợp giám sát và giảm thiểu lưu lượng bất thường với xác minh người dùng.

Tính năng

Anti-DDoS Guard

- Giám sát kết nối TCP/UDP trên Linux.
- Phát hiện SYN flood, UDP flood và port scan.
- Rate limiting toàn cục và theo đường dẫn.
- WAF-lite phát hiện các mẫu request đáng ngờ.
- Lọc IP, CIDR IPv4/IPv6.
- Tự động chuyển sang Under-Attack Mode khi lưu lượng vượt ngưỡng.
- Quản lý ban/unban IP.
- API quản trị, thống kê và Prometheus metrics.

Human Shield

- Xác minh người dùng bằng Proof-of-Work SHA-256.
- CAPTCHA hình ảnh khi cần thiết.
- Phân tích hành vi trình duyệt.
- Kiểm tra fingerprint và các dấu hiệu bot.
- Session dùng một lần, liên kết với IP và User-Agent.
- Cookie xác minh có chữ ký HMAC-SHA256.

Công nghệ

- Python 3.10+
- FastAPI / ASGI
- Uvicorn
- asyncio, hashlib, hmac, ipaddress
- Pillow (tùy chọn, phục vụ CAPTCHA hình ảnh)
- Linux `/proc/net`
- ipset / nftables (tùy chọn)

Cấu trúc

KING-CHEATS/
├── antiddos_guard.py
└── human_shield.py

Triển khai

Có hai hướng tích hợp:

1. ASGI in-process

Import middleware và mount ứng dụng bảo vệ vào ứng dụng FastAPI. Phù hợp với website sử dụng Python và ASGI.

2. Multi-site qua reverse proxy

Có thể đặt Nginx hoặc Caddy phía trước nhiều domain để triển khai lớp bảo vệ mạng và HTTP.

Lưu ý: Human Shield hiện là ứng dụng ASGI, không tự động bảo vệ website PHP, Node.js hoặc static nếu chưa có lớp tích hợp tương ứng.

Yêu cầu hệ thống

- Python 3.10 trở lên.
- FastAPI và Uvicorn.
- Linux nếu sử dụng đầy đủ chức năng giám sát L4 và chặn IP ở kernel.
- Quyền phù hợp để cấu hình ipset/nftables.
- Pillow nếu sử dụng CAPTCHA hình ảnh.

Giới hạn bảo mật

- State hiện được lưu trong RAM từng process, chưa đồng bộ giữa nhiều worker hoặc nhiều server.
- WAF-lite dựa trên regex, không thay thế WAF chuyên dụng.
- Chặn ở tầng ứng dụng không thể xử lý mọi cuộc tấn công DDoS vượt băng thông máy chủ.
- Cookie xác minh chưa hỗ trợ thu hồi sớm bằng blacklist JTI.
- Cần cấu hình trusted proxy chính xác khi sử dụng reverse proxy.
- API quản trị cần được bảo vệ bằng thông tin xác thực mạnh.

Lưu ý

KING CHEATS cung cấp các cơ chế giảm thiểu rủi ro và xác minh người dùng. Hiệu quả bảo vệ phụ thuộc vào cấu hình, hạ tầng triển khai và quy mô lưu lượng tấn công.

KING CHEATS — Website Protection System.


## Updated multi-language security components

See [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md) for Python, Node.js/TypeScript, Go, reverse-proxy, and Cloudflare deployment guidance. Application middleware is supplementary; upstream edge mitigation is required for volumetric DDoS.
