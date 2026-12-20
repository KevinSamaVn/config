# neko-fakehello v1.0

VLESS + REALITY độc lập, không dùng Cloudflare hay CloudFront, có gửi một gói ClientHello giả (SNI "sạch") ngay trước gói thật.
Chạy riêng, không đụng neko-setup: dịch vụ `neko-fakehello`, cổng, khoá và UUID riêng. Chưa gắn vào Neko Panel, nên chưa tính dung lượng và thiết bị.

## Cơ chế
Dùng FinalMask `header-custom` của Xray (lớp ngụy trang cuối, chạy sau TLS/REALITY). Client gửi một gói cố định là ClientHello giả mang SNI sạch (mặc định `www.speedtest.net`). Server được cấu hình cùng gói đó nên đọc và bỏ nó đi, rồi mới bắt tay REALITY như bình thường (SNI thật `www.microsoft.com`).
Khác với cách "TTL thấp / sai checksum": gói giả này là dữ liệu hợp lệ trên đường truyền, nên không cần root, không cần tạo gói thô.

## Cài (trên VPS, root)
1. `scp neko-fakehello.sh root@IP:/root/`
2. `sudo bash neko-fakehello.sh` (hỏi 5 mục, Enter = mặc định)
3. `sudo bash neko-fakehello.sh test` (tự kiểm tra, xem bên dưới)
4. Mở cổng (mặc định 8443/tcp) ở tường lửa của nhà cung cấp VPS.

## Lệnh
- `link`: in lại link và đường dẫn JSON
- `status`: xem dịch vụ
- `test`: dựng client thử + bộ ghi gói ngay trên VPS. Báo ĐẠT khi (1) gói đầu tiên trên dây mang SNI giả, (2) qua server ra internet được
- `sni <tên miền>`: đổi SNI của gói giả, tạo lại link (khách phải nhập link mới)
- `uninstall`: gỡ hoàn toàn (không đụng Xray và neko-setup)

## Nhập vào app
- Link `vless://...` có tham số `fm` (FinalMask). App phải dùng lõi Xray đủ mới và đọc được `fm`.
- Nếu app không nhận `fm`: dùng file `/root/neko-fakehello-client.json` (v2rayNG: thêm cấu hình tuỳ chỉnh).
- Lưu ý: server BẮT BUỘC có gói giả. App không gửi gói giả sẽ không kết nối được.

## Giới hạn
- Gói giả cố định cho mọi kết nối của cấu hình này (đổi bằng lệnh `sni`).
- DPI có ghép lại luồng TCP sẽ thấy cả hai ClientHello. Kỹ thuật này chỉ hợp với DPI chỉ nhìn gói dữ liệu đầu tiên.
- SNI thật là `www.microsoft.com`, không phải tên miền Neko, nên chặn theo tên miền Neko không áp dụng được cho cấu hình này.
- Chưa kiểm tra với Shadowrocket (không dùng lõi Xray). Shadowrocket có tính năng chia nhỏ ClientHello (fragment) riêng.
