[![Featured on Chợ Dev](https://chodev.pro/api/badges/web?theme=light)](https://chodev.pro/p/web?utm_source=chodev_badge&utm_medium=readme&utm_campaign=featured_on_chodev&ref=badge-web)

# KING CHEATS — Website Protection

**Bộ công cụ bảo vệ website gồm Anti-DDoS Guard và Human Shield**, viết bằng Python. Dự án tập trung vào giám sát kết nối, giới hạn yêu cầu, lọc request đáng ngờ và xác minh trình duyệt trước khi cho phép truy cập.

> Đây là lớp bảo vệ bổ sung ở máy chủ/ứng dụng. Không có middleware Python nào có thể tự xử lý mọi cuộc tấn công volumetric vượt quá băng thông hoặc năng lực đường truyền. Với hệ thống public-facing, hãy kết hợp bảo vệ từ CDN, nhà cung cấp hosting hoặc ISP.

## Thành phần

### 1. Anti-DDoS Guard — `Antiddos.py`

Lớp giám sát và giảm thiểu lưu lượng bất thường, gồm:

- Theo dõi trạng thái kết nối TCP/UDP trên Linux.
- Phát hiện dấu hiệu bất thường như SYN/UDP flood và port scanning.
- Giới hạn tốc độ request toàn cục và theo đường dẫn.
- Theo dõi số lượng kết nối và các trạng thái TCP.
- WAF-lite kiểm tra một số mẫu request phổ biến, chẳng hạn traversal, SQLi/XSS và dấu hiệu truy cập tài nguyên nhạy cảm.
- Hỗ trợ địa chỉ IP và mạng CIDR IPv4/IPv6.
- Danh sách IP/CIDR cần chặn; hỗ trợ tải blocklist từ URL đã cấu hình.
- Tự chuyển sang chế độ Under-Attack khi lưu lượng vượt ngưỡng.
- Quản lý ban/unban, ghi audit log và cung cấp bộ đếm metrics.
- Tùy chọn tích hợp cơ chế chặn ở kernel thông qua ipset/nftables khi môi trường hỗ trợ.

### 2. Human Shield — `Check human.py`

Lớp xác minh trình duyệt/người dùng, gồm:

- Proof-of-Work dựa trên SHA-256.
- CAPTCHA hình ảnh; có phép toán dự phòng khi không tạo được ảnh.
- Phân tích một số tín hiệu tương tác trình duyệt và browser fingerprint.
- Session xác minh có thời hạn, liên kết với IP và User-Agent.
- Cookie xác minh có chữ ký HMAC-SHA256.
- Giới hạn tốc độ cho các endpoint challenge và submit.
- Honeypot và giới hạn số lần thử CAPTCHA.
- Có thể điều chỉnh mức xác minh qua cấu hình.

Các tín hiệu fingerprint và hành vi chỉ mang tính heuristic; không thể khẳng định tuyệt đối một request là bot hay người thật. Nên kiểm thử với người dùng hợp lệ trước khi bật chế độ enforce trên website đang hoạt động.

## Cấu trúc repository

```text
Web/
├── Antiddos.py
├── Check human.py
└── README.md
```

## Yêu cầu

- Python 3.10 trở lên.
- Linux được khuyến nghị cho các chức năng giám sát L4 và tích hợp chặn ở kernel.
- Các thư viện Python mà mã nguồn import tại runtime, bao gồm FastAPI và Uvicorn cho thành phần ASGI.
- Pillow là tùy chọn cho CAPTCHA hình ảnh.
- Quyền hệ thống phù hợp nếu bật ipset/nftables.

Do repository hiện chỉ giữ hai file mã nguồn và README, hãy cài các dependency cần thiết trong môi trường triển khai theo những import và tính năng bạn bật. Không chạy ứng dụng với quyền root nếu không cần thiết.

## Triển khai và cấu hình

1. Clone repository:

   ```bash
   git clone https://github.com/manoff02uia-design/Web.git
   cd Web
   ```

2. Tạo môi trường ảo và cài các dependency cần thiết:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install fastapi uvicorn pillow
   ```

   Trên Windows, kích hoạt môi trường bằng `.venv\\Scripts\\activate`. Pillow chỉ cần thiết nếu sử dụng CAPTCHA hình ảnh; các tính năng L4 phụ thuộc môi trường Linux và công cụ hệ thống tương ứng.

3. Đọc phần cấu hình mặc định trong từng file trước khi triển khai. Đặc biệt:
   - Chỉ bật tin cậy `X-Forwarded-For` khi đã khai báo đúng proxy đáng tin cậy.
   - Giữ secret key an toàn; không commit secret, cookie key hoặc dữ liệu banlist chứa thông tin nhạy cảm.
   - Bảo vệ API quản trị và chỉ mở endpoint quản trị trong mạng tin cậy.
   - Kiểm tra cấu hình firewall và quyền ipset/nftables trước khi bật chặn kernel.
   - Thử nghiệm ở staging và theo dõi false positive trước khi bật enforce trên production.

## Giới hạn và lưu ý bảo mật

- Đây không phải dịch vụ scrubbing hay giải pháp chống DDoS ở cấp nhà mạng.
- Lọc ở tầng ứng dụng không thể cứu máy chủ nếu đường truyền upstream đã bị bão hòa.
- WAF-lite dựa trên mẫu/regex, không thay thế WAF chuyên dụng hoặc quy trình kiểm thử bảo mật.
- Một số trạng thái, bộ đếm và session được lưu trong bộ nhớ của process; nhiều worker hoặc nhiều máy chủ cần kiến trúc chia sẻ trạng thái phù hợp.
- Chặn IP có thể ảnh hưởng người dùng dùng chung NAT, proxy hoặc mạng di động. Tránh ngưỡng quá chặt.
- Fingerprint, CAPTCHA và Proof-of-Work có thể gây bất tiện hoặc loại nhầm người dùng hợp lệ; cần có phương án giám sát và điều chỉnh.
- Cấu hình proxy sai có thể khiến hệ thống nhận diện sai IP nguồn.
- Hãy cập nhật dependency, giới hạn quyền tiến trình, sao lưu cấu hình và kiểm tra log định kỳ.

## Đóng góp

Báo lỗi hoặc đề xuất cải tiến bằng GitHub Issues. Khi gửi báo cáo, hãy cung cấp phiên bản Python, hệ điều hành, cấu hình đã lược bỏ thông tin bí mật và log liên quan.

## License

Chưa chỉ định giấy phép sử dụng trong repository. Vui lòng liên hệ chủ dự án trước khi phân phối lại hoặc sử dụng trong sản phẩm thương mại.

---

**KING CHEATS — Website Protection System**
