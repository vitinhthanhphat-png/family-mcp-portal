# Family MCP Portal (AGPL-3.0 · Docker Self-Hosted)

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)
[![Docker Multi-Arch](https://img.shields.io/badge/docker-linux%2Famd64%20%7C%20linux%2Farm64-2496ED.svg)](#khởi-chạy-nhanh-bằng-docker)

Cổng **MCP (Model Context Protocol)** tự host cho **trợ lý gia đình Việt Nam** (Ông Bà · Bố Mẹ · Các bé), dùng chung đồng thời cho:
- **`xiaozhi.me`** (dán Link WSS → tự động nối outbound WebSocket, **không cần mở port NAT** kể cả khi chạy trên NAS/PC cá nhân!).
- **`Gemini Live`** (`GET /v1/gemini/bootstrap` + `POST /v1/tools/call` cho ES3C40P, app điện thoại hoặc client tự phát triển).
- **Chuẩn MCP mở** (`POST /mcp` JSON-RPC 2.0 cho Claude, n8n, app tương lai).
- **Tích hợp sẵn `TechshareVN-Music-Server-for-AI` (Loa R1 / XiaoZhi)** để tìm & phát nhạc YouTube, thư viện nhạc nội bộ và Radio.

---

## 5 Pack Công Cụ (26 Công Cụ Thực Chiến)

1. **Pack 1 — Đời sống Việt Nam (`vietnam_life`):** Thời tiết (`Open-Meteo`), Lịch Vạn Niên Âm/Dương + ngày lễ (100% offline chính xác), Tin tức 24h (RSS VnExpress/Tuổi Trẻ), Tìm kiếm Web (DuckDuckGo), Tỷ giá & Tài chính VN, Tiện ích VN (Biển số 63 tỉnh, Tính lương Gross→Net / BHXH / TNCN, Tra mức phạt giao thông).
2. **Pack 2 — Học tập & Tri thức (`study_stem`):** Giải Toán bằng `sympy` trong sandbox AST cô lập (không bịa số, chống mã độc/DoS!), Tính khối lượng mol Hóa học & công thức Vật lý, Bách khoa Wikipedia tiếng Việt, Trợ lý Ngoại ngữ đa ngôn ngữ.
3. **Pack 3 — Gia đình chung (`family_hub` — SQLite + FTS5 bỏ dấu tiếng Việt):** Sổ nhớ gia đình (ghi / tìm / xóa — tự khóa xóa & cách ly thành viên ở `Kids Mode`), Nhắc lịch & uống thuốc / sinh nhật / ngày giỗ, Danh sách đi chợ chung + gợi ý *"Hôm nay ăn gì"*.
4. **Pack 4 — Giải trí, Thiếu nhi & Nhạc R1 (`kids_media`):** Kể chuyện cho bé / đêm khuya / kỹ năng sống / tiếu lâm VN, Trò chơi *Ai Là Triệu Phú* lưu trạng thái, Tìm & phát nhạc YouTube / Kho nhạc nội bộ / Radio qua **`TechshareVN-Music-Server-for-AI`**.
5. **Pack 5 — Quản lý Bé (`parental_control`, Opt-in per device):** Hồ sơ từng bé + hạn mức ngày dùng chung đa thiết bị theo giờ VN, điều khiển 1 chạm (*Giờ học · Giờ ngủ · Khóa ngay · +15 phút*), chặn YouTube/TikTok/Roblox qua **AdGuard Home** (`--profile parental`), điều khiển **Android TV** qua ADB LAN an toàn (RFC1918 + port 5555), **Telegram Bot Long-Polling** duyệt xin thêm giờ & xác thực 2FA lệnh mở khóa bằng giọng nói, **Golang Windows Service Agent** ([agents/windows-agent](./agents/windows-agent/README.md)) qua WebSocket `/ws/agent`, và **iOS/iPadOS `.mobileconfig` DoH** sinh QR cài 1 chạm.

---

## Khởi chạy nhanh bằng Docker

### Chế độ 1: Chạy Local / NAS cá nhân (Synology, TrueNAS, ZimaOS, Raspberry Pi, Windows Docker Desktop)
Không cần mở port ra Internet — kết nối `xiaozhi.me` đi theo chiều **outbound**, chỉ cần máy/NAS có mạng Internet:

```bash
cp .env.example .env
docker compose up -d --build
```
Mở trình duyệt tại: `http://<IP_MAY_HOAC_NAS>:8090`

> Khi `ADMIN_PASSWORD` trống, Portal chạy **chế độ LAN mở** không cần đăng nhập cho thiết bị trong mạng nội bộ (`RFC1918` / loopback), và **tự động từ chối (`403`)** mọi IP công cộng.

### Chế độ 2: Chạy kèm Music Server loa R1 & AdGuard Home Parental Control trên cùng Docker network
```bash
# Chạy kèm Music Server R1:
docker compose --profile music up -d

# Chạy kèm AdGuard Home (Quản lý Bé — nhớ đặt ADGUARD_DNS_BIND_IP=<IP_LAN_NAS> trong .env!):
docker compose --profile parental up -d

# Chạy trọn bộ Portal + Music R1 + AdGuard Parental Control:
docker compose --profile music --profile parental up -d
```
- Mặc định `music-server` chỉ lắng nghe trên `MUSIC_BIND_HOST=127.0.0.1` (Portal giao tiếp trực tiếp qua mạng nội bộ Docker `http://music-server:8765`).
- Nếu loa R1 trong mạng LAN nhà bạn cũng cần kết nối thẳng tới cổng `8765` trên máy host, hãy đặt `MUSIC_BIND_HOST=0.0.0.0` trong `.env`.
- *(Nếu bạn đã chạy sẵn `TechshareVN-Music-Server-for-AI` trên NAS/VPS ở cổng `8765` hoặc qua Cloudflare `/k/<bridge_key>`, chỉ cần điền URL đó vào tab **Nhạc R1 & Cài đặt**.)*

### Chế độ 3: Public ra Internet (VPS / Cloudflare Tunnel / Nginx)
1. **Bắt buộc** đặt mật khẩu mạnh cho **`ADMIN_PASSWORD`** (nếu cấu hình `API_TOKEN` hoặc `PUBLIC_BASE_URL` công cộng mà để trống `ADMIN_PASSWORD`, Portal sẽ **Fail-Closed trả `503`** để bảo vệ bạn).
2. Đặt **`BIND_HOST=127.0.0.1`** để cổng `8090` chỉ lắng nghe cục bộ, không lộ trực tiếp ra Internet.
3. Đặt **`PUBLIC_BASE_URL=https://mcp.domain-cua-ban.com`** và **`TRUST_PROXY_HEADERS=1`** (khi chạy sau Cloudflare Tunnel / Nginx / Caddy để nhận đúng IP người dùng thật & chống brute-force).
4. *(Tùy chọn cho VPS công cộng)* Đặt **`BLOCK_PRIVATE_UPSTREAMS=1`** nếu VPS không kết nối tới máy chủ nhạc/WSS nội bộ trong LAN.
5. Trỏ Cloudflare Tunnel / Nginx Reverse Proxy về `http://127.0.0.1:8090`.

---

## Kết nối các hệ thống AI

- **`xiaozhi.me`:** Vào `xiaozhi.me` → Agent → MCP Settings → copy `Link WSS` (`wss://...`, bắt buộc dùng `wss://` cho máy chủ công cộng) → dán vào tab **Thiết bị & Kết nối** trên Portal → chọn các Pack muốn bật (bật `Kids Mode` cho máy của bé) → bấm **Thêm & Kết nối**.
- **`Gemini Live` (ES3C40P / App):** Tạo thiết bị loại `Gemini Live` trên Portal để nhận **`Device Token` (chỉ hiển thị 1 lần duy nhất)**, sau đó:
  - Lúc mở phiên gọi: `GET /v1/gemini/bootstrap` (header `Authorization: Bearer <token>` hoặc `X-API-Key: <token>`) → nhận `systemInstruction` + `functionDeclarations`.
  - Khi nhận `toolCall`: `POST /v1/tools/call` với `{"name": "...", "args": {...}}` → nhận `{ok, text, data, device_action}`.
  - Khi cần đổi hoặc xem lại khóa mới, bấm nút **🔄 Tạo lại Token** trên bảng Thiết bị (token cũ bị vô hiệu hóa ngay).
- **Chuẩn MCP HTTP:** `POST /mcp` (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call`) với header `Authorization: Bearer <token>` hoặc `X-API-Key: <token>`. *(Xác thực qua `?token=` trên URL bị tắt mặc định; chỉ bật `ALLOW_QUERY_TOKEN=1` nếu thiết bị cũ không gửi được HTTP header.)*

---

## Bảo mật Mặc định & Biến môi trường

| Biến môi trường | Mặc định | Mục đích |
|---|---|---|
| `BIND_HOST` | `0.0.0.0` | Giao diện mạng host cho cổng `8090` (`0.0.0.0` cho Home LAN/ZimaOS; `127.0.0.1` cho VPS sau Tunnel/Nginx) |
| `MUSIC_BIND_HOST` | `127.0.0.1` | Giao diện mạng host cho sidecar `music-server` (`--profile music`; đặt `0.0.0.0` nếu loa R1 trong LAN gọi thẳng cổng `8765`) |
| `ADMIN_PASSWORD` | *(trống)* | Mật khẩu quản trị Web UI (phiên đăng nhập bằng Cookie `HttpOnly; SameSite=Strict` ký HMAC, chống brute-force & CSRF). **Bắt buộc** khi có `API_TOKEN` hoặc `PUBLIC_BASE_URL` công cộng |
| `TRUST_PROXY_HEADERS` | `0` | Đặt `1` **chỉ khi** đứng sau Reverse Proxy tin cậy (`Cloudflare Tunnel`, `Nginx`, `Caddy`) trên localhost/LAN |
| `BLOCK_PRIVATE_UPSTREAMS` | `0` | Mặc định `0` cho phép LAN/Docker `MUSIC_SERVER_URL` & luôn chặn cloud metadata `169.254.169.254`/loopback; đặt `1` trên VPS công cộng để chặn cả IP RFC1918 |
| `ALLOW_QUERY_TOKEN` | `0` | Tắt `?token=` mặc định chống lộ khóa qua URL/log; đặt `1` chỉ khi cần tương thích client cũ |
| `ENABLE_DOCS` | `0` | Tắt `/docs`, `/redoc`, `/openapi.json` khi bật chế độ bảo vệ; đặt `1` chỉ để debug nội bộ |
| `GITHUB_REPO` | `vitinhthanhphat-png/family-mcp-portal` | **Chỉ đọc từ biến môi trường (ENV-only)** — không thể sửa qua Web UI hay `/api/settings` nhằm chống tấn công chuỗi cung ứng |

**Các lớp gia cố bảo mật kích hoạt sẵn:**
- **Fail-Closed & LAN-Only:** Khi không có `ADMIN_PASSWORD`, mọi IP công cộng bị từ chối (`403`); nếu lỡ đặt `API_TOKEN` hoặc `PUBLIC_BASE_URL` công cộng mà thiếu `ADMIN_PASSWORD`, `/api/*` tự khóa (`503`).
- **Phiên quản trị an toàn:** Web UI dùng `POST /api/auth/login` + `POST /api/auth/logout` với cookie phiên `HttpOnly; SameSite=Strict` (không lưu mật khẩu trong `localStorage`), khóa tạm thời chống dò mật khẩu theo IP và kiểm tra CSRF (`Sec-Fetch-Site` / `Origin`).
- **Token 1 lần & Băm SHA-256:** `device_token` chỉ lưu dạng mã băm SHA-256 trong SQLite (tự động migrate thiết bị cũ khi nâng cấp), chỉ hiển thị 1 lần lúc tạo hoặc xoay khóa qua nút **🔄 Tạo lại Token**.
- **Cô lập Container & Chuỗi cung ứng:** Chạy dưới người dùng không phải root `appuser` (UID `10001`), thư mục `/app` thuộc `root:root` chỉ đọc (`chmod -R a-w /app`), bật `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 128`, `mem_limit: 512m`; tách gọn `requirements.txt` (production runtime) và `requirements-dev.txt` (test/dev).

---

## Tự động cập nhật từ GitHub Releases (SHA-256 + Auto-Rollback)

Giống cơ chế của `TechshareVN-Music-Server-for-AI`:
- Nguồn cập nhật `GITHUB_REPO` được cấu hình cố định qua biến môi trường (`.env` / `docker-compose.yml`) và hiển thị chỉ đọc trên Web UI để đảm bảo an toàn chuỗi cung ứng.
- Vào tab **🎵 Nhạc R1 & Cài đặt** → mục **Cập nhật phần mềm tự động**:
  1. Bấm **Kiểm tra bản mới** (`POST /api/updates/check`) để đọc phiên bản mới nhất từ `GITHUB_REPO`.
  2. Bấm **Cập nhật ngay** (`POST /api/updates/app`): kiểm tra chống hạ cấp phiên bản (anti-downgrade), tải `family-mcp-portal-bundle.tar.gz` + `SHA256SUMS` chỉ từ host GitHub hợp lệ, xác thực mã băm **SHA-256**, giải nén an toàn chống zip-slip/tar-bomb, chạy `python -m app.selftest` trong môi trường tối giản không chứa bí mật, lưu vào `/data/releases/staged` rồi yêu cầu `supervisor.py` (exit `42`) tráo bản mới mà **không cần build lại Docker image**.
  3. **Auto-Rollback:** Nếu bản mới lỗi/crash trong `< 10 giây` đầu, `supervisor.py` tự động khôi phục lại `/data/releases/prev` (hoặc bản mặc định trong image `/app`). Bạn cũng có thể bấm **Khôi phục bản cũ (Rollback)** bất cứ lúc nào.
- Khi đẩy tag `v*.*.*` (ví dụ `git tag v0.1.0 && git push origin v0.1.0`), GitHub Actions (`.github/workflows/release.yml`) tự động cài `requirements-dev.txt`, chạy `pytest`, đóng gói bundle + `SHA256SUMS`, tạo GitHub Release và đẩy Docker image đa kiến trúc (`linux/amd64`, `linux/arm64`) lên GHCR với quyền tối thiểu theo từng job.

---

## Giấy phép (License)

Copyright © 2026 **TechshareVN**.

Dự án được phát hành theo giấy phép **[GNU Affero General Public License v3.0 (AGPL-3.0-or-later)](./LICENSE)**:
- Miễn phí cho cá nhân, gia đình và cộng đồng tự triển khai (self-host) trên PC, NAS, Raspberry Pi hoặc VPS.
- Mọi tổ chức/cá nhân chỉnh sửa mã nguồn và vận hành thành dịch vụ mạng (SaaS / Web Portal) cho người dùng khác **bắt buộc phải công khai lại toàn bộ mã nguồn đã sửa đổi** theo cùng giấy phép AGPL-3.0.
- Các đơn vị có nhu cầu tích hợp mã đóng hoặc cấp phép thương mại riêng (*Commercial / Dual License*), vui lòng liên hệ **TechshareVN**.
