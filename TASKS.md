# AXP · Kế hoạch phát triển giao thức

Mốc rà soát 22/12/2026 · AXP Lab 0.21.0 · Core 0.6.1 · Linux x64, Linux ARM64 và Windows x64.

Phạm vi là kết nối mạng riêng được cấp phép. Ô trống chỉ công việc chưa nghiệm thu đủ, kể cả phần đã có mã. Chỉ đánh dấu hoàn thành sau khi có mã, kiểm thử và kết quả tái lập được. Các mục nghiên cứu cần ghi quyết định tiếp tục hoặc dừng trước khi bổ sung thư viện.

## Tình trạng triển khai

- [AXP-01, 02, 07–10, 24, 34](axp-core/README.md) đã có hồ sơ chọn tên TLS, TUN, Wintun, IPv6, quản lý peer và bảo vệ tuyến. Cần đối chiếu từng tiêu chí trên mỗi hệ điều hành. Xem [kiểm thử Linux](.github/tun.sh), [Windows](.github/windows-ip.py) và [nhiều peer](.github/tun-peers.sh).
- AXP-27–30 cần mở rộng bằng chứng tương thích cho AXP-IP 0.4, 0.5 và QUIC. Các ô đã đóng bên dưới giữ nguyên phạm vi ban đầu.
- AXP-14, 17, 36 đã có QUIC, chuyển máy chủ và xếp hạng thụ động theo phiên. [CI của ab17589](https://github.com/creyt2012/AXP/actions/runs/50612818416) đã qua ba nền tảng. Chưa có lịch sử qua lần khởi động, đo chủ động hay di chuyển phiên liên tục.

## Rà soát P0 ngày 22/12/2026

- AXP-02 đạt phạm vi Linux. [CI 3a61da5](https://github.com/creyt2012/AXP/actions/runs/50959692829) tách kiểm thử workspace khỏi TUN hai namespace và nhiều peer. [tun.sh](.github/tun.sh) kiểm tra ping hai chiều, HTTP, ngắt phiên, phục hồi tuyến. [tun-peers.sh](.github/tun-peers.sh) đối chiếu đích được phép, từ chối, thu hồi và dọn giao diện.
- AXP-03 và AXP-18 đạt phạm vi phiên bản và hợp đồng truyền tải hiện tại. Trên Windows x64, AXP Lab 0.21.0, Core 0.6.1, `cargo run --offline --locked --bin axp-lab -- compat` đạt 25 cặp ALPN TCP, 20 tổ hợp required_delivery, mẫu TCP 0.1–0.5 và QUIC 0.1. `cargo test --offline --locked --workspace` đạt 142 ca, bỏ qua 5 theo cấu hình. [Kiểm thử QUIC](tests/quic.rs) kiểm tra ALPN hai đầu và quyền mở 0, 1, 2 luồng. Cấu hình mâu thuẫn bị từ chối trước khi tạo adapter. Quyền mở luồng của peer được xác minh sau bắt tay, trước khi đọc adapter.
- AXP-19 còn phụ thuộc AXP-04. Cần đo mất gói, độ trễ và bộ nhớ sau nhiều chu kỳ tải và đóng phiên. AXP-20 có bộ thử chung nhưng chờ nghiệm thu AXP-19. AXP-21 chờ AXP-20. AXP-01 đã đạt kiểm thử xác thực trên Linux x64, ARM64 và Windows x64. AXP-05 và AXP-06 còn các tiêu chí vòng đời CA và fuzz bên dưới.

## Thứ tự triển khai đề xuất

1. Hoàn tất AXP-04 và nghiệm thu các mục phụ thuộc AXP-19–21.
2. Xác minh vòng đời chứng chỉ, khôi phục mạng và tách quyền trước khi thử tải dài hạn.
3. Đo trên nhiều máy, đánh giá độc lập và áp dụng điều kiện phát hành.

P0 là nền tảng cần kiểm chứng trước khi mở rộng. P1 hoàn thiện chức năng và độ tin cậy. P2 là thử nghiệm có thể dừng nếu kết quả không đủ thuyết phục. Mã số dùng để tham chiếu, thứ tự thực hiện theo các phụ thuộc.

## P0 · Đặc tả và kiểm chứng

[Spec](axp-core/README.md#protocol-boundaries-and-version-selection) · [Tests](axp-core/src/conformance.rs) · `cargo test --release --locked -p axp-core conformance`

- [x] **AXP-27 · Đặc tả giao thức** — Tách AXP Lab khỏi AXP-IP. Với từng phiên bản IP từ 0.1 đến 0.3, ghi bảng trường, thứ tự byte, giới hạn, trạng thái hợp lệ và hành vi khi gặp lỗi. Đối chiếu với mã nguồn, ghi nhận chỗ khác biệt và quyết định hành vi chuẩn trước khi sửa.
- [x] **AXP-28 · Kiểm chứng máy trạng thái** — Lập mô hình độc lập cho mở phiên, trao đổi, chờ phản hồi, hết hạn và đóng. Dùng đồng hồ giả để kiểm tra đúng thời điểm hết hạn. Mọi chuỗi làm phiên đã đóng nhận thêm dữ liệu hoặc PONG cũ gia hạn phiên đều phải tạo ca lỗi tái lập được. Phụ thuộc AXP-27.
- [x] **AXP-29 · Bộ kiểm thử tuân thủ đặc tả** — Công bố mẫu byte hợp lệ và sai kèm kết quả mong đợi cho từng phiên bản. Tính mẫu độc lập với bộ mã hóa đang được kiểm tra. Chạy lại cùng bộ mẫu trên Linux và Windows, báo mã mẫu khi có sai lệch. Phụ thuộc AXP-27.
- [x] **AXP-30 · Mô phỏng sự cố có thể lặp lại** — Mỗi kịch bản lưu giá trị khởi tạo, lịch sự kiện, giới hạn bước và trạng thái cuối. Chạy hai lần phải cho cùng thứ tự sự kiện và kết quả kể cả khi có đọc ngắn, hàng đợi đầy hoặc ngắt giữa phiên. Phụ thuộc AXP-28.

## P0 · Điều kiện để thay đổi giao thức an toàn

- [x] **AXP-01 · SNI và danh tính máy chủ** — Dùng tên DNS hợp lệ của máy chủ trong hồ sơ và chứng chỉ. Kiểm thử tên đúng, sai SAN, chứng chỉ hết hạn, CA lạ và cấu hình cũ. Từ chối xác thực sai trước khi thay đổi mạng. [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066)
  - 22/12/2026 · Trên Linux và Windows, client kích hoạt TUN/Wintun sau khi xác thực máy chủ trên chính kết nối TCP hoặc QUIC được dùng. Chế độ auto chờ xác thực TCP khi QUIC hết thời gian. Thiết bị được giữ qua các lần kết nối lại. Hồ sơ mới chưa cài kill switch trong lúc bắt tay đầu tiên, bộ lọc còn lại từ lần chạy trước được giữ nguyên nếu xác thực thất bại. [CI e09ca25](https://github.com/creyt2012/AXP/actions/runs/51019670423) đạt 11/11.
  - 22/12/2026 · [CI 38c11f6](https://github.com/creyt2012/AXP/actions/runs/51028242091) đạt 11/11. Chạy `cargo test --locked --test pki managed_server_identity_matrix` để đối chiếu SNI máy chủ nhận qua TCP/TLS và QUIC khi có tên riêng hoặc thiếu trường `server_name` (mặc định `axp.test`). Hai transport từ chối sai SAN, hết hạn, chưa có hiệu lực và CA lạ. Hồ sơ cũ được thử trên Linux TUN với TCP và QUIC, Windows Wintun với auto chuyển sang TCP.
- [x] **AXP-02 · Kiểm thử tunnel đầu cuối** — Dùng hai môi trường Linux cô lập có TUN, xác minh dữ liệu hai chiều, đích được phép và bị từ chối, ngắt giữa phiên và dọn tài nguyên. Lưu kết quả riêng với kiểm thử bắt tay trong bộ nhớ.
- [x] **AXP-03 · Thương lượng phiên bản và khả năng** — Mở rộng `axp-lab compat` bằng mẫu bản tin cố định cho từng phiên bản. Hai đầu phải chọn cùng phiên bản, từ chối phiên không có phiên bản chung và không âm thầm bỏ yêu cầu bắt buộc.
  - 21/12/2026 · Trên Windows x64, `cargo run --locked --bin axp-lab -- compat` kiểm tra 25 cặp ALPN đơn phiên bản từ 0.1 đến 0.5, thứ tự ưu tiên và mẫu byte cố định. [Kiểm thử TCP/TLS](tests/transport.rs) đối chiếu MTU hai đầu và xác nhận lỗi 4 byte khi server 0.5 có MTU 1279. Xem kết quả rà soát ngày 22/12 và AXP-21 bên dưới.
- [ ] **AXP-04 · Giới hạn tài nguyên** — Quy định ngân sách hàng đợi, số luồng và bộ nhớ cho mỗi phiên. Thử với đầu nhận chậm, kiểm tra tổn thất, độ trễ và khả năng giải phóng bộ nhớ sau đóng phiên.
  - 21/12/2026 · [Giới hạn phiên](src/transport.rs) áp dụng sau bắt tay TLS và khi tạo QUIC. Trên Windows x64, `cargo test --locked --test transport --test quic` kiểm tra hai bên khi TLS chưa được ghi ra socket, khi QUIC hết 32 luồng và khi có lại luồng trống. Còn thiếu đo độ trễ, mất gói và bộ nhớ sau nhiều chu kỳ tải trên nhiều máy.
  - 22/12/2026 · [Bài thử TUN](.github/tun-load.py) chạy trong `sudo bash .github/tun.sh` trên Linux. TCP và QUIC mỗi loại giữ một máy chủ qua 6 phiên, 64 ping mỗi phiên, tạm dừng đầu nhận 150 ms ở phiên thứ ba. Đo p95, cực đại, mất gói, RSS và số descriptor sau đóng. Ngưỡng hồi quy CI tạm đặt tối đa 2 gói mất mỗi phiên, RSS tăng tối đa 8 MiB so với phiên đầu và không tăng số descriptor. Còn cần đo tải dài hạn trên nhiều máy.
  - 22/12/2026 · CI chạy 6 chu kỳ QUIC trên loopback, mỗi chu kỳ 4 phiên đồng thời × 512 gói 1.024 byte. Kiểm tra phản hồi, đo p95 và giới hạn mức tăng bộ nhớ khi nghỉ ở 8 MiB, số luồng tăng tối đa 2 so với chu kỳ đầu. AXP Lab chạy riêng `soak 60 4` và lưu CSV 7 ngày. Vẫn cần đo tải nhiều giờ trên nhiều máy và xác định ngân sách từng phiên.
  - 22/12/2026 · Khi hàng đợi datagram QUIC không còn đủ chỗ, AXP-IP chuyển gói mới sang luồng một chiều, giữ nguyên gói đang chờ gửi. [Kiểm thử](tests/quic.rs) xác nhận dung lượng hàng đợi không đổi khi chuyển luồng và dùng lại datagram khi có chỗ. Giới hạn 32 tác vụ gửi trong pump vẫn áp dụng. Cần đo thêm độ trễ và thứ tự nhận khi tải cao.
  - 22/12/2026 · CI gửi dồn 80 gói QUIC 1.024 byte, kiểm tra nội dung và số thứ tự, đo p95 và cực đại từ lúc bắt đầu gửi đến khi pump giao gói. Đếm gói đến sau số thứ tự lớn hơn. [AXP Lab endurance](.github/workflows/endurance.yml) chạy thủ công 7.200 giây với 4 client trên mỗi máy, lưu CSV 7 ngày. Ba máy chạy loopback độc lập. Vẫn cần thử đường truyền giữa các máy.
  - 22/12/2026 · [Kiểm thử tải hai giờ](https://github.com/creyt2012/AXP/actions/runs/50996859327) tại c332487 hoàn thành 345.335 phiên AXP Lab, 11.050.720 probe, 0 phiên lỗi. RSS trung vị toàn tiến trình từ phút 10–20 đến phút 110–120 trên Windows x64 là 8.376 → 8.244 KiB, Linux x64 5.336 → 5.436 KiB, Linux ARM64 4.624 → 4.688 KiB. Không có cảnh báo tăng bộ nhớ. [Bài QUIC riêng](https://github.com/creyt2012/AXP/actions/runs/50996848283) nhận đủ 80 gói mỗi máy, gồm 62 datagram và 18 qua luồng, lần lượt có 23, 22 và 44 gói lệch thứ tự. Còn mở kiểm thử liên máy và ngân sách bộ nhớ mỗi phiên.
- [ ] **AXP-05 · Vòng đời chứng chỉ** — Đã có CA ngoại tuyến, CSR và cấu hình CA cho máy chủ nhiều peer cùng client được quản lý. Còn kiểm tra gia hạn, thay CA, thu hồi thiết bị trong phiên đang chạy và nạp lại lỗi. Xác minh các thiết bị còn quyền vẫn hoạt động và nhật ký không chứa khóa riêng. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
  - 21/12/2026 · [Lệnh thay chứng chỉ client](axp-core/README.md#rotate-a-linux-peer-certificate) cho máy chủ Linux TCP và QUIC. Trên Windows x64, `cargo test --locked --lib rotation_requires` xác nhận từ chối chứng chỉ sai định dạng, hết hạn, chưa có hiệu lực hoặc chỉ dành cho máy chủ. [Kiểm thử Linux](.github/tun-peers.sh) bao gồm thay chứng chỉ khi đang kết nối và kiểm tra cấu hình cũ khi có lỗi. Còn mở phần thay CA, gia hạn tự động và kiểm tra nhật ký.
  - 21/12/2026 · [Kiểm tra hạn chứng chỉ](axp-core/README.md#check-certificate-expiry) theo yêu cầu. Trên Windows x64, `cargo test --offline --locked --lib --test peers certificate` đạt 4 ca gồm kiểm tra biên thời gian, mã thoát và dữ liệu giả trong lỗi. Linux TCP và QUIC có báo cáo chứng chỉ client đang áp dụng. Chưa tự động gửi cảnh báo hoặc gia hạn.
  - 21/12/2026 · [Thay chứng chỉ máy chủ Linux](axp-core/README.md#rotate-a-running-linux-server-certificate) khi TCP hoặc QUIC đang hoạt động. Trên Windows x64, `cargo test --offline --locked --lib` đạt 15 ca gồm kiểm tra khóa, tên DNS, thời hạn và mục đích chứng chỉ. [Kiểm thử Linux](.github/tun-peers.sh) kiểm tra duy trì phiên, cấp bundle, khởi động lại và quay về danh tính cũ. Client phải cập nhật chứng chỉ đã ghim trước khi kết nối lại.
  - 21/12/2026 · [Chuyển chứng chỉ theo lịch](axp-core/README.md#schedule-a-server-certificate-transition). Máy chủ Linux tự kích hoạt chứng chỉ đã cấp trước. Profile Linux và Windows cho phép tin cậy tạm thời hai chứng chỉ. Trên Windows x64, `cargo test --locked --offline --test peers --lib --bin axp-tun` đạt 30 ca, bỏ qua 1 ca theo cấu hình. Còn thiếu tự xin và cấp lại chứng chỉ, chuyển CA, phân phối chứng chỉ mới và tự gỡ chứng chỉ cũ trên client.
- [ ] **AXP-06 · Kiểm thử bộ giải mã** — Tạo tập dữ liệu hồi quy cho trường độ dài, phân mảnh, EOF, PONG sai và bản tin không biết. Chạy fuzz trên bộ phân tích cục bộ và lưu mẫu tối thiểu khi phát sinh lỗi. Không được panic, treo hoặc vượt ngân sách bộ nhớ.
  - 15/12/2026 · [2b4ce3e](https://github.com/creyt2012/AXP/commit/2b4ce3e02b0e088d2d5f8698f60bac52d35d98eb) · Đã kiểm tra 2.048 lịch đọc có thể tái lập và 44 ca EOF cho 0.2/0.3. Giới hạn số lần đọc và kích thước bộ giải mã.
  - 15/12/2026 · [a893eb1](https://github.com/creyt2012/AXP/actions/runs/49395826044) · Đã đo cấp phát heap trên luồng giải mã với 12.429 tổ hợp dữ liệu hợp lệ và PING/PONG. Thu gọn lỗi cấp phát theo tiền tố hợp lệ, ghi mẫu vào nhật ký. Chưa bao phủ mọi kiểu đầu vào và mọi loại lỗi.
  - [7df951c](https://github.com/creyt2012/AXP/actions/runs/49403296323) · 8.412 ca EOF, 281 ca sai định dạng và 4 lỗi heartbeat. Ngưỡng kiểm thử 256 byte cấp phát mỗi lần gọi trên luồng đo. Thu gọn theo tiền tố giữ nguyên loại lỗi và điều kiện vượt ngưỡng.
  - [6a558b2](https://github.com/creyt2012/AXP/actions/runs/49460211852) · Sinh 4.096 mẫu IPv4 với tiêu đề 20–60 byte và 4.096 cặp PING/PONG mỗi lượt CI. Chạy lại bằng AXP_TEST_SEED=49460211852 và lệnh cargo test --locked -p axp-core --test heap_budget. Kiểm tra dữ liệu sinh theo đặc tả, EOF và ngân sách heap. Chưa kiểm tra fuzz theo độ phủ mã hoặc tự thu gọn mọi loại lỗi.

## P0 · Kiến trúc Transport Module

[Transport](src/transport.rs) khai báo giới hạn gói, luồng độc lập, datagram và thứ tự byte. Hồ sơ Linux và Windows kiểm tra `required_delivery` trước khi tạo adapter. [TCP/TLS](src/transport_tcp.rs) dùng chung cho tunnel Linux, Windows và máy chủ TCP nhiều peer. AXP Core vẫn độc lập với thư viện TLS.

Ngày 20/12/2026 trên Windows x64, chạy `cargo test --offline --locked --test transport --test quic --lib --bin axp-tun` đạt 26 ca, 2 ca bỏ qua theo cấu hình. [Bảy ca transport](tests/transport.rs) kiểm tra cấu hình, phân loại lỗi, bắt tay TLS, hủy, hết hạn và xử lý gói qua bộ nhớ. Kiểm tra chéo Linux musl bằng `cargo check --locked --target x86_64-unknown-linux-musl --bin axp-tun`.

- AXP-18 · 22/12/2026 · Windows x64, AXP Lab 0.21.0, Core 0.6.1. `cargo test --offline --locked --test transport --test quic` đạt 19 ca, 2 ca bỏ qua theo cấu hình. TCP IPv4 với yêu cầu ordered bắt tay riêng từng ALPN 0.1–0.4, từ chối 0.5 chỉ dành cho dual và phiên bản lạ. QUIC 0.1 với independent yêu cầu mở được hai luồng một chiều ngay sau bắt tay, trước khi đọc adapter. Thử máy chủ cấp 0, 1 và 2 luồng, kiểm tra ba gói khi không có datagram. Profile any giữ hành vi cũ. Đối chiếu với binary lịch sử nằm ở AXP-21. Bản v0.20.0 chưa có axp-tun.
- AXP-19, 22 · 21/12/2026 · [Kiểm thử QUIC](tests/quic.rs) chặn datagram và không cấp luồng gửi trên loopback. Kiểm tra giới hạn 32 gói, hủy tác vụ và đóng từ peer. [AXP-IP 0.4/0.5](axp-core/src/ip_session.rs) dùng chung thời hạn đóng hai giây. Linux bỏ và báo một gói chờ nếu thiết bị đang nghẽn khi dừng. Windows trả lời một lần khi hai đầu cùng đóng. Chạy `cargo test --locked --test quic saturated_sender` và `cargo test --locked -p axp-core repeated_and_crossed_close`. Còn cần kiểm thử TUN bị nghẽn trên thiết bị thật, thống kê dữ liệu tồn và kiểm tra hủy khi mở socket TCP.
- AXP-19 · 22/12/2026 · AXP Lab 0.21.0, Core 0.6.1, Windows x64. `cargo test --offline --locked --lib --test transport --test quic` đạt 36 ca, 2 ca bỏ qua theo cấu hình. Client quản lý kiểm tra yêu cầu dừng mỗi 50 ms khi mở TCP, giữ hạn 5 giây cho một lần mở. Kiểm tra hủy trước khi mở, hủy khi đang chờ, hết hạn, giải phóng tác vụ và bắt tay TLS thành công. [Kịch bản Linux](.github/tun.sh) kiểm tra ngắt ở SYN-SENT trong 2 giây và khôi phục tuyến IPv6. Còn kiểm tra TUN nghẽn trên thiết bị thật và thống kê dữ liệu tồn.
- AXP-19 · 22/12/2026 · AXP Lab 0.21.0, Core 0.6.1. Khi đóng cục bộ, Linux TCP 0.4/0.5 ghi số gói và byte IP chờ thiết bị. Linux TCP 0.4/0.5 và Windows TCP 0.5 đếm riêng gói IP đến muộn, loại PING/PONG. Không tính dữ liệu trong TLS, kernel hay QUIC. Windows x64 chạy `cargo test --offline --locked -p axp-core discard_is_idempotent` đạt 1 ca và `cargo test --offline --locked --bin axp-tun` đạt 3 ca. [Kiểm thử Linux](src/bin/service/tun_duplex.rs) dùng hàng đợi Unix datagram đầy và TLS loopback để kiểm tra CLOSE/CLOSED. Sau khi sửa khai báo mô-đun dùng chung cho axp và axp-tun trên Windows, `cargo test --offline --locked --workspace` đạt 138 ca và bỏ qua 3 ca. Cần đo riêng khi TUN thật bị nghẽn.
- AXP-19 · 22/12/2026 · [QUIC](src/quic.rs) báo cáo số gói gửi chưa hoàn tất và số luồng nhận chưa giao, kèm tổng byte của từng chiều sau khi các tác vụ kết thúc. Không tính datagram, bộ đệm nội bộ của Quinn hoặc xác nhận từ bên nhận. [Thử nghiệm](tests/quic.rs) với 32 gói × 96 byte bị chặn cho kết quả 3.072 byte khi hủy hoặc đóng từ peer và 0 byte sau khi gửi hết.
- AXP-20 · 22/12/2026 · Windows x64, AXP Lab 0.21.0, Core 0.6.1, `cargo test --offline --locked --workspace` đạt 139 ca và bỏ qua 3 ca theo cấu hình. `shared_tls_and_quic_record_boundaries` chạy cùng dữ liệu IPv4 trên TCP/TLS AXP-IP 0.1 và luồng QUIC 0.1 qua loopback, kiểm tra 96 byte, đúng MTU, thiếu một byte và vượt MTU. Datagram nguyên tử không có trường hợp đọc ngắn như luồng byte.
- AXP-20 · 22/12/2026 · Windows x64, AXP Lab 0.21.0, Core 0.6.1. `cargo test --offline --locked --workspace` đạt 142 ca, 3 ca bỏ qua theo cấu hình. [Bộ thử chung](tests/quic.rs) dùng TCP/TLS 0.1–0.5 và QUIC 0.1 trên loopback. Thử IPv4 trên cả năm phiên bản TCP, IPv6 trên 0.5 và QUIC, ngắt sau 17 byte, kiểm tra gói thiếu hoặc vượt MTU. Mô phỏng lỗi ghi IPv4 WriteZero cho TCP, luồng QUIC và datagram, kiểm tra chỉ giao một lần. Datagram nguyên tử nên không áp dụng hủy giữa bản tin. [Phân loại lỗi](tests/transport.rs) giữ nguyên chính sách thử lại khi mất kết nối QUIC qua thao tác đọc hoặc ghi. Phụ thuộc AXP-19.
- AXP-19/20 · 22/12/2026 · [Thử lỗi ghi TUN Linux](.github/tun.sh) trên TCP/TLS và QUIC trong hai namespace mạng. Hạ TUN máy chủ, kiểm tra một lần ghi lỗi với gói IPv4 36 byte, kiểm tra đường kết nối bên dưới và máy chủ còn hoạt động. Bật lại TUN, TCP tự kết nối lại, QUIC chạy lại client đơn phiên. Kiểm tra gói mới đến đúng một lần và không nhận gói cũ trong cửa sổ quan sát. Lỗi thiết bị bị hạ khác với hàng đợi đầy. Kiểm tra nghẽn hàng đợi riêng bên dưới.
- AXP-19/20 · 22/12/2026 · Windows x64, AXP Lab 0.21.0, Core 0.6.1. `cargo test --offline --locked --workspace` đạt 142 ca, 5 ca bỏ qua theo cấu hình. [Linux](.github/tun.sh) tạm dừng tiến trình đọc TUN với hàng đợi 16 gói, gửi 256 datagram, kiểm tra bộ đếm tx_dropped và ping sau khi tiếp tục cùng phiên TCP hoặc QUIC. [Windows](.github/windows-ip.py) chạy riêng `full_send_ring_recovers_without_reopening` với Wintun 0.14.1, lấp đầy bộ đệm gửi 128 KiB, kiểm tra ERROR_BUFFER_OVERFLOW và ghi lại trên cùng phiên sau khi giải phóng. Thử nghiệm Linux theo chiều kernel sang ứng dụng. Wintun thử ở lớp adapter, chưa đo phục hồi toàn phiên VPN dưới tải kéo dài.
- AXP-21 · 22/12/2026 · AXP Lab 0.21.0, Core 0.6.1. [DuplexIo](src/transport.rs) tách đọc, ghi và đóng phiên khỏi vòng xử lý gói Linux và Windows. [Session](src/transport_tcp.rs) giữ socket và trạng thái TLS. AXP Core chọn bộ giải mã 0.2–0.5, vẫn không có phụ thuộc TCP/TLS ngoài thư viện chuẩn. Windows x64 chạy `cargo test --offline --locked --workspace` đạt 142 ca, 5 ca bỏ qua theo cấu hình. Kiểm tra chéo Linux musl đã biên dịch. [CI tương thích](.github/tunnel-compat.sh) ghép axp-tun hiện tại với năm commit lịch sử trên Linux x64, kiểm tra ALPN và ping ở hai vai trò. Chỉ 0.5 mang IPv6. [Windows](.github/windows-compat.py) ghép hai vai trò cho pipe 0.1 (00af004bf8) và Wintun 0.5 (81d3f18e2a). Đối chiếu từng byte cho pipe và độ tăng bộ đếm nhận IPv4/IPv6 trên hai adapter cho Wintun. Các bản Windows lịch sử này không có 0.2–0.4. Các bài thử chạy trên một runner, không đo hiệu năng Internet.

- [x] **AXP-18 · Hợp đồng truyền tải** — Phân biệt luồng byte có thứ tự và datagram giữ ranh giới bản tin. Mỗi mô-đun khai báo giới hạn kích thước, đặc tính giao nhận và khả năng hỗ trợ nhiều luồng. Từ chối cấu hình không đáp ứng yêu cầu trước khi tạo giao diện mạng. Phụ thuộc AXP-03.
- [ ] **AXP-19 · Vòng đời và lỗi kết nối** — Quy định hành vi khi mở, xác thực, đọc ghi từng phần, hủy và đóng. Phân biệt hết thời gian, đầu kia đóng, lỗi xác thực và lỗi giao thức. Kiểm thử đóng hai lần, hủy khi hàng đợi đầy và lỗi giữa bản tin. Phụ thuộc AXP-04, AXP-18.
- [ ] **AXP-20 · Bộ kiểm thử chung cho transport** — Dùng mô-đun trong bộ nhớ để tái hiện đọc ngắn, ghi ngắn, chặn tạm thời và đóng bất ngờ. Mỗi transport phải chạy cùng bộ kiểm thử theo khả năng đã khai báo. Ca không áp dụng phải ghi rõ lý do. Phụ thuộc AXP-19.
- [ ] **AXP-21 · Tách TCP/TLS hiện tại thành mô-đun tham chiếu** — Giữ tương thích cấu hình, xác thực hai chiều và bản tin 0.1–0.3. Đối chiếu kết quả với bản cũ ở cả hai vai trò. Không thêm phụ thuộc TCP hay TLS vào `axp-core`. Phụ thuộc AXP-01, AXP-02, AXP-20.

## P1 · Mật mã và quản lý khóa

- [ ] **AXP-31 · Thay đổi nhà cung cấp mật mã** — Tách cấu hình thư viện khỏi logic phiên. Ghi nhận nhóm khóa thực sự được thương lượng trong bài thử. Nếu thiếu thuật toán bắt buộc, phải báo lỗi rõ ràng. Chạy lại kiểm thử danh tính và tương thích với cấu hình hiện hành. Phụ thuộc AXP-01, AXP-03, AXP-21.
- [ ] **AXP-32 · Cập nhật khóa lưu lượng trong phiên** — Phân biệt cập nhật khóa TLS với thay chứng chỉ thiết bị. Kiểm thử cơ chế do thư viện TLS hỗ trợ khi hai đầu cùng cập nhật, khi dữ liệu đang truyền và khi đóng phiên. Đối chiếu dữ liệu hai đầu và kiểm tra nhật ký không có khóa. Phụ thuộc AXP-05, AXP-31.
- [ ] **AXP-33 · Kiểm tra phát lại và bí mật chuyển tiếp** — Xác định thao tác nào được phép lặp và thao tác nào chỉ được áp dụng một lần. Kiểm thử bản tin trùng trong cùng phiên và sau kết nối lại bằng dữ liệu giả. Ghi bằng chứng về chế độ bắt tay, chính sách khôi phục phiên và các giới hạn chưa kiểm chứng. Phụ thuộc AXP-28, AXP-31.

## P1 · Chức năng mạng riêng

- [ ] **AXP-07 · Routing Engine** — Mở rộng bộ lọc đích thành chính sách định tuyến theo CIDR có quy tắc ưu tiên rõ ràng. Kiểm tra mạng chồng lấn, xung đột và vòng lặp. Quyền phía server luôn giới hạn lựa chọn của client. Phụ thuộc AXP-02.
- [ ] **AXP-08 · Hoàn tác cấu hình mạng** — Ghi nhận thay đổi thuộc phiên. Thử lỗi giữa từng bước, dừng đột ngột và khởi động lại. Khôi phục tuyến và DNS do AXP quản lý, giữ nguyên thay đổi độc lập của hệ điều hành. Phụ thuộc AXP-07.
- [ ] **AXP-09 · DNS tích hợp** — Hỗ trợ split DNS cho miền nội bộ. Kiểm tra A, AAAA, NXDOMAIN, timeout và hai hồ sơ đồng thời. Khi DNS riêng lỗi, tên nội bộ không được gửi sang DNS công cộng. Phụ thuộc AXP-08. [systemd-resolved](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)
- [ ] **AXP-10 · IPv6 Tunnel** — Xác định định dạng gói, chính sách và khả năng tương thích hai ngăn xếp. Kiểm tra IPv6 hai chiều, ICMPv6, gói sai chiều dài và peer chỉ hỗ trợ IPv4. Phụ thuộc AXP-03, AXP-07.
- [ ] **AXP-11 · Path MTU** — Phân biệt MTU giao diện với kích thước dữ liệu truyền được. Kiểm tra đường truyền có MTU giảm và thông báo Packet Too Big, ghi nhận nguyên nhân mất gói. Phụ thuộc AXP-02. [RFC 8201](https://www.rfc-editor.org/rfc/rfc8201) · [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899)
- [ ] **AXP-12 · Multiplexing** — Xác định cách mở, hủy, đóng từng luồng và chia ngân sách công bằng. Đo tác động khi một luồng bị nghẽn. Phân biệt giới hạn của TCP với lỗi điều phối AXP, tránh ghép kênh hai lần khi transport đã hỗ trợ. Phụ thuộc AXP-03, AXP-04.

## P1 · Độ tin cậy và an toàn vận hành

- [ ] **AXP-22 · Dừng phiên có kiểm soát** — Ngừng nhận dữ liệu mới, giới hạn thời gian chờ và báo riêng lượng dữ liệu còn tồn. Kiểm thử khi hai đầu cùng đóng. Không coi dữ liệu đã ghi vào socket là đã tới đích. Phụ thuộc AXP-19.
- [ ] **AXP-23 · Kiểm tra cấu hình trước khi áp dụng** — Mở rộng lệnh kiểm tra hồ sơ hiện có để phát hiện xung đột giữa transport, địa chỉ, MTU, DNS và tuyến. Kiểm tra ngoại tuyến phải chạy được khi không có quyền quản trị và không sửa mạng. Phụ thuộc AXP-18.
- [ ] **AXP-24 · Nạp lại cấu hình nguyên tử** — Nếu một mục không hợp lệ, giữ toàn bộ cấu hình đã chạy. Kiểm tra khi đổi nhiều trường cùng lúc và khi hai yêu cầu cập nhật trùng nhau. Tách thay đổi áp dụng ngay khỏi thay đổi cần tạo phiên mới. Phụ thuộc AXP-08, AXP-23.
- [ ] **AXP-25 · Tách quyền hệ điều hành** — Xác định thao tác nào thực sự cần đặc quyền trên Linux. Kiểm thử bộ phân tích bản tin và tác vụ truyền dữ liệu không cần quyền root sau khởi tạo. Xác nhận lỗi thiếu quyền không để lại thay đổi mạng. Phụ thuộc AXP-02, AXP-08.
- [ ] **AXP-26 · Chẩn đoán bảo vệ dữ liệu riêng tư** — Kiểm thử nhật ký mặc định với dữ liệu giả có dấu nhận biết. Không xuất khóa, nội dung gói, truy vấn DNS hay thông tin nhận dạng thiết bị ngoài danh sách cho phép. Mã lỗi vẫn phải phân biệt được các nhóm sự cố. Phụ thuộc AXP-19.

## P1 · Phục hồi và đo chất lượng

- [ ] **AXP-34 · Bảo vệ lưu lượng khi mất kết nối (kill switch)** — Cho phép bật riêng theo hồ sơ. Trong môi trường cô lập, xác minh lưu lượng thuộc mạng riêng và DNS nội bộ không chuyển sang đường ngoài khi tunnel lỗi. Kiểm tra cả IPv4 và IPv6, đường quản trị được phép và khôi phục trạng thái ban đầu khi người dùng tắt chế độ này. Phụ thuộc AXP-08, AXP-09, AXP-10, AXP-25.
- [ ] **AXP-35 · Ngủ, đánh thức và thay đổi đồng hồ** — Mô phỏng ngủ dài hơn thời hạn phiên và thay đổi giờ hệ thống theo hai chiều. Không sử dụng lại phiên hết hạn, không nhân đôi tuyến hoặc tác vụ nền. Xác minh trạng thái DNS sau khi thức dậy. Phụ thuộc AXP-24, AXP-30.
- [ ] **AXP-36 · Đo chất lượng phiên** — Định nghĩa đơn vị, cửa sổ mẫu và cách tính RTT, biến thiên độ trễ và tỷ lệ phản hồi thiếu. Tách phản hồi thiếu ở tầng ứng dụng khỏi mất gói mạng. Kiểm tra kết quả bằng chuỗi thời gian đã biết, kể cả trường hợp không có mẫu. Phụ thuộc AXP-26, AXP-30.
- [ ] **AXP-37 · Kiểm tra rò rỉ tài nguyên dài hạn** — Mở rộng bài soak hiện có với chu kỳ mở, hủy, kết nối lại và thu hồi thiết bị. Ghi bộ nhớ, số luồng và mô tả tệp trước tải, sau khởi động nóng và sau khi nghỉ. Chốt ngưỡng trước khi chạy 24 giờ và lưu chuỗi đo nếu vượt ngưỡng. Phụ thuộc AXP-04, AXP-22, AXP-26.

## P2 · Đánh giá transport trước khi chọn

- [ ] **AXP-13 · Bộ đo so sánh transport** — Dùng TCP/TLS làm mốc. Ghi p50/p95/p99, thông lượng hữu ích, CPU, bộ nhớ và chi phí bắt tay trên cùng phần cứng, cùng dữ liệu, có và không có mất gói. Phụ thuộc AXP-21.
- [ ] **AXP-14 · QUIC Transport** — So sánh stream với QUIC DATAGRAM về thứ tự, mất gói, MTU và độ trễ giữa các luồng. Xác nhận hành vi khi peer không hỗ trợ datagram. Phụ thuộc AXP-11, AXP-12, AXP-13. [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) · [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221)
- [ ] **AXP-15 · WebSocket Transport** — Đánh giá nhu cầu tương tác với dịch vụ WebSocket được quản lý. Kiểm tra phân mảnh bản tin nhị phân, giới hạn kích thước, đóng kết nối và độ trễ so với TCP/TLS. Phụ thuộc AXP-13. [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)
- [ ] **AXP-16 · gRPC Transport** — Đánh giá streaming hai chiều trên HTTP/2. Kiểm tra hủy luồng, deadline, điều tiết lưu lượng, đầu đọc chậm và tài nguyên sau hủy. Phụ thuộc AXP-12, AXP-13. [gRPC Flow Control](https://grpc.io/docs/guides/flow-control/) · [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113)
- [ ] **AXP-17 · Chuyển mạng và phục hồi phiên** — Thử đổi địa chỉ, mất mạng ngắn và hết hạn phiên trong mạng thử nghiệm. Đo thời gian phục hồi, số gói mất hoặc trùng và xác nhận quyền của thiết bị bị thu hồi không được khôi phục. Phụ thuộc AXP-05, AXP-08, AXP-13.

## P2 · Nghiên cứu có đối chứng

- [ ] **AXP-38 · Trao đổi khóa hậu lượng tử kết hợp** — So sánh nhóm khóa hiện tại với phương án kết hợp trên cùng môi trường. Tách số liệu OpenSSL thử độc lập khỏi kết quả AXP. Đo byte bắt tay, thời gian, CPU, bộ nhớ và khả năng tương tác hai chiều. Chỉ đề xuất tích hợp khi có kết quả từ chính AXP. Phụ thuộc AXP-31, AXP-13.
- [ ] **AXP-39 · Tối ưu cấp phát và sao chép** — Đo số lần cấp phát và số byte sao chép mỗi gói. Thử từng thay đổi riêng cho tái sử dụng bộ đệm, giảm sao chép và xử lý theo lô. So sánh với mốc TCP/TLS, kiểm tra dữ liệu cũ không xuất hiện trong gói mới và loại thay đổi vượt ngân sách bộ nhớ hoặc độ trễ. Phụ thuộc AXP-13, AXP-37.
- [ ] **AXP-40 · Khả năng triển khai bằng ngôn ngữ thứ hai** — Viết bộ đọc mẫu độc lập chỉ dựa vào đặc tả. Đối chiếu kết quả và loại lỗi với Rust cho toàn bộ mẫu hợp lệ, sai và bị cắt. Ghi lại điểm mơ hồ cần sửa trong đặc tả trước khi quyết định phạm vi SDK. Phụ thuộc AXP-29.

## Đề xuất mở rộng sau khi ổn định lõi

- [ ] **AXP-41 · Kiểm tra chủ động** — Giới hạn tần suất, thời gian chờ và lưu lượng đo tới các máy chủ trong hồ sơ.
- [ ] **AXP-42 · Lịch sử chất lượng** — Kiểm tra thời hạn lưu, xóa lịch sử và cách ly từng hồ sơ.
- [ ] **AXP-43 · Ổn định lựa chọn** — Mô phỏng mạng dao động, đo số lần đổi máy chủ và thời gian phục hồi.
- [ ] **AXP-44 · Di chuyển phiên** — Đo mất gói, trùng gói và kiểm tra quyền sau khi đổi đường mạng.
- [ ] **AXP-45 · Điều khiển tắc nghẽn** — So sánh các chế độ của thư viện trên cùng điều kiện mạng.
- [ ] **AXP-46 · Tái sử dụng kết nối** — Xác nhận cách ly danh tính và loại bỏ kết nối đã hết quyền.
- [ ] **AXP-47 · Phân tích hiệu năng** — Xác định chi phí CPU và bộ nhớ của TCP và QUIC theo AXP-13.
- [ ] **AXP-48 · Sự cố mạng** — Tái lập mất gói, trễ, đổi thứ tự và mất kết nối bằng cùng cấu hình thử.
- [ ] **AXP-49 · Thử nghiệm nhiều máy** — Ngắt máy chính và đo phục hồi trên máy dự phòng độc lập.
- [ ] **AXP-50 · Đánh giá độc lập** — Ghi phạm vi, kết quả và bằng chứng xử lý phát hiện.
- [ ] **AXP-51 · Điều kiện phát hành** — Chặn phát hành khi thiếu kiểm thử bắt buộc hoặc còn lỗi nghiêm trọng.
- [ ] **AXP-52 · Bản dựng tái lập và chữ ký** — So sánh hai bản dựng sạch và xác minh chữ ký gói phân phối.

## Điều kiện nghiệm thu

Mỗi thay đổi có một ca thành công và một ca thất bại. Ghi phiên bản, môi trường, lệnh chạy, kết quả và giới hạn còn lại. Với thay đổi định dạng bản tin, chạy thêm hai chiều giữa bản mới và bản cũ. Tách số liệu mô phỏng, máy ảo và máy thật. Không dùng số đo localhost để kết luận hiệu năng Internet.
