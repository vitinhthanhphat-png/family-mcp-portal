# Family MCP Portal (AGPL-3.0 · Docker Self-Hosted)

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)
[![Docker Multi-Arch](https://img.shields.io/badge/docker-linux%2Famd64%20%7C%20linux%2Farm64-2496ED.svg)](#khởi-chạy-nhanh-bằng-docker)

Cổng **MCP (Model Context Protocol)** tự host cho **trợ lý gia đình Việt Nam** (Ông Bà · Bố Mẹ · Các bé), dùng chung đồng thời cho:
- **`xiaozhi.me`** (dán Link WSS → tự động nối outbound WebSocket, **không cần mở port NAT** kể cả khi chạy trên NAS/PC cá nhân!).
- **`Gemini Live`** (`GET /v1/gemini/bootstrap` + `POST /v1/tools/call` cho ES3C40P, app điện thoại hoặc client tự phát triển).
- **Chuẩn MCP mở** (`POST /mcp` JSON-RPC 2.0 cho Claude, n8n, app tương lai).
- **Tích hợp sẵn `TechshareVN-Music-Server-for-AI` (Loa R1 / XiaoZhi)** để tìm & phát nhạc YouTube, thư viện nhạc nội bộ và Radio.

---

## 4 Pack Công Cụ (Đợt 1 — 20 Công Cụ Thực Chiến)

1. **Pack 1 — Đời sống Việt Nam (`vietnam_life`):** Thời tiết (`Open-Meteo`), Lịch Vạn Niên Âm/Dương + ngày lễ (100% offline chính xác), Tin tức 24h (RSS VnExpress/Tuổi Trẻ), Tìm kiếm Web (DuckDuckGo), Tỷ giá & Tài chính VN, Tiện ích VN (Biển số 63 tỉnh, Tính lương Gross→Net / BHXH / TNCN, Tra mức phạt giao thông).
2. **Pack 2 — Học tập & Tri thức (`study_stem`):** Giải Toán bằng `sympy` (không bịa số!), Tính khối lượng mol Hóa học & công thức Vật lý, Bách khoa Wikipedia tiếng Việt, Trợ lý Ngoại ngữ đa ngôn ngữ.
3. **Pack 3 — Gia đình chung (`family_hub` — SQLite + FTS5 bỏ dấu tiếng Việt):** Sổ nhớ gia đình (ghi / tìm / xóa — tự khóa xóa ở `Kids Mode`), Nhắc lịch & uống thuốc / sinh nhật / ngày giỗ, Danh sách đi chợ chung + gợi ý *"Hôm nay ăn gì"*.
4. **Pack 4 — Giải trí, Thiếu nhi & Nhạc R1 (`kids_media`):** Kể chuyện cho bé / đêm khuya / kỹ năng sống / tiếu lâm VN, Trò chơi *Ai Là Triệu Phú* lưu trạng thái, Tìm & phát nhạc YouTube / Kho nhạc nội bộ / Radio qua **`TechshareVN-Music-Server-for-AI`**.

---

## Khởi chạy nhanh bằng Docker

### Chế độ 1: Chạy Local / NAS cá nhân (Synology, TrueNAS, ZimaOS, Raspberry Pi, Windows Docker Desktop)
Không cần mở port ra Internet — kết nối `xiaozhi.me` đi theo chiều **outbound**, chỉ cần máy/NAS có mạng Internet:

```bash
cp .env.example .env
docker compose up -d --build
```
Mở trình duyệt tại: `http://<IP_MAY_HOAC_NAS>:8090`

### Chế độ 2: Chạy kèm Music Server loa R1 trên cùng Docker network
```bash
# Đặt MUSIC_SERVER_URL=http://music-server:8765 trong .env (hoặc nhập thẳng trong tab Nhạc R1 trên Web)
docker compose --profile music up -d
```
*(Nếu bạn đã chạy sẵn `TechshareVN-Music-Server-for-AI` trên NAS/VPS ở cổng `8765` hoặc qua Cloudflare `/k/<bridge_key>`, chỉ cần điền URL đó vào tab **Nhạc R1 & Cài đặt**.)*

### Chế độ 3: Public ra Internet (VPS / Cloudflare Tunnel / Nginx)
1. Đặt mật khẩu mạnh cho **`ADMIN_PASSWORD`** và **`API_TOKEN`** trong `.env`.
2. Đặt **`PUBLIC_BASE_URL=https://mcp.domain-cua-ban.com`**.
3. Trỏ Cloudflare Tunnel / Nginx Reverse Proxy về `http://127.0.0.1:8090`.

---

## Kết nối các hệ thống AI

- **`xiaozhi.me`:** Vào `xiaozhi.me` → Agent → MCP Settings → copy `Link WSS` → dán vào tab **Thiết bị & Kết nối** trên Portal → chọn các Pack muốn bật (bật `Kids Mode` cho máy của bé) → bấm **Thêm & Kết nối**.
- **`Gemini Live` (ES3C40P / App):** Tạo thiết bị loại `Gemini Live` trên Portal để lấy `Device Token`, sau đó:
  - Lúc mở phiên gọi: `GET /v1/gemini/bootstrap` (header `Authorization: Bearer <token>`) → nhận `systemInstruction` + `functionDeclarations`.
  - Khi nhận `toolCall`: `POST /v1/tools/call` với `{"name": "...", "args": {...}}` → nhận `{ok, text, data, device_action}`.
- **Chuẩn MCP HTTP:** `POST /mcp` (JSON-RPC 2.0: `initialize`, `tools/list`, `tools/call`) với header `Authorization: Bearer <token>`.

---

## Tự động cập nhật từ GitHub Releases (SHA-256 + Auto-Rollback)

Giống cơ chế của `TechshareVN-Music-Server-for-AI`:
- Vào tab **🎵 Nhạc R1 & Cài đặt** → mục **Cập nhật phần mềm tự động**:
  1. Bấm **Kiểm tra bản mới** (`POST /api/updates/check`) để đọc phiên bản mới nhất từ `GITHUB_REPO`.
  2. Bấm **Cập nhật ngay** (`POST /api/updates/app`): tải `family-mcp-portal-bundle.tar.gz` + `SHA256SUMS`, xác thực mã băm **SHA-256**, giải nén an toàn chống zip-slip, chạy `python -m app.selftest`, lưu vào `/data/releases/staged` rồi yêu cầu `supervisor.py` (exit `42`) tráo bản mới mà **không cần build lại Docker image**.
  3. **Auto-Rollback:** Nếu bản mới lỗi/crash trong `< 10 giây` đầu, `supervisor.py` tự động khôi phục lại `/data/releases/prev` (hoặc bản mặc định trong image). Bạn cũng có thể bấm **Khôi phục bản cũ (Rollback)** bất cứ lúc nào.
- Khi đẩy tag `v*.*.*` (ví dụ `git tag v0.1.0 && git push origin v0.1.0`), GitHub Actions (`.github/workflows/release.yml`) tự động chạy `pytest`, đóng gói bundle + `SHA256SUMS`, tạo GitHub Release và đẩy Docker image đa kiến trúc (`linux/amd64`, `linux/arm64`) lên GHCR!

---

## Giấy phép (License)

Copyright © 2026 **TechshareVN**.

Dự án được phát hành theo giấy phép **[GNU Affero General Public License v3.0 (AGPL-3.0-or-later)](./LICENSE)**:
- Miễn phí cho cá nhân, gia đình và cộng đồng tự triển khai (self-host) trên PC, NAS, Raspberry Pi hoặc VPS.
- Mọi tổ chức/cá nhân chỉnh sửa mã nguồn và vận hành thành dịch vụ mạng (SaaS / Web Portal) cho người dùng khác **bắt buộc phải công khai lại toàn bộ mã nguồn đã sửa đổi** theo cùng giấy phép AGPL-3.0.
- Các đơn vị có nhu cầu tích hợp mã đóng hoặc cấp phép thương mại riêng (*Commercial / Dual License*), vui lòng liên hệ **TechshareVN**.
