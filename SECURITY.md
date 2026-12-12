# Security Notes & Threat Model (`LANP` v1)

Tài liệu này ghi nhận toàn bộ các lỗ hổng bảo mật đã được kiểm tra và khắc phục trong dự án **LAN Sync & Monitor**, cùng các **rủi ro còn tồn tại / giới hạn phạm vi thiết kế** cần hiểu rõ khi vận hành hoặc bảo vệ đồ án.

---

## 1. Các lỗ hổng đã phát hiện & khắc phục trong mã nguồn

| ID | Mức độ | Lỗ hổng / Điểm yếu | Cách khắc phục đã triển khai | Vị trí mã nguồn |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | Cao | **Tấn công xả cache chống phát lại xuyên peer (Cross-Peer Nonce Cache Eviction):** Cache `seenNonces` dùng chung toàn cục (4.096 mục) cho phép 1 peer độc hại spam 4.097 gói tin hợp lệ để đẩy sạch nonce cũ của các peer khác, mở cửa cho tấn công replay `CLIPBOARD_SYNC` / `FILE_REQ`. | Chuyển sang cache **cô lập theo từng `senderUuid`** (`maxNoncesPerPeer = 256`, `maxTrackedPeers = 256`, outer LRU `accessOrder = true` giữ peer hoạt động thường xuyên). Spam từ 1 peer không thể đẩy nonce của peer khác. | `IdentityVerifier.java` |
| **SEC-02** | Cao | **Cạn kiệt luồng / Slowloris DoS trên TCP:** `TcpServer` và `MainFrame` trước đây dùng `Executors.newCachedThreadPool()` không giới hạn thread và không giới hạn số kết nối đồng thời, dễ bị treo JVM nếu kẻ tấn công mở hàng nghìn kết nối TCP rồi giữ im chờ `20s` timeout. | Thay bằng **bounded daemon `ThreadPoolExecutor`** và chốt **giới hạn kết nối đồng thời toàn cục (`64`) + theo từng IP nguồn (`16`)** ngay tại `acceptLoop()`, đóng ngay kết nối vượt ngưỡng và ghi log `SECURITY_WARNING` (có throttle chống ngập log). | `TcpServer.java`, `MainFrame.java` |
| **SEC-03** | Cao | **Giả mạo định dạng file thực thi (Extension Spoofing) & Unicode BiDi/RLO:** Kẻ tấn công có thể đổi `.exe` thành `.pdf`/`.jpg`, dùng double extension (`invoice.pdf.exe`), độn khoảng trắng (`report.pdf       .exe`), hoặc chèn ký tự đảo chiều Unicode `U+202E` (`RLO`). | Lọc toàn bộ ký tự Unicode BiDi/RLO (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F`, `U+061C`), zero-width và dấu chấm thừa; phát hiện double extension & whitespace padding; **kiểm tra Magic Bytes** (`MZ`, `ELF`, `Mach-O`, `#!`, `OLE2`) gom tối đa 64 byte đầu qua cả các chunk nhỏ và hủy ngay lập tức nếu phát hiện giả mạo. | `FileSafety.java`, `FileSignatureInspector.java`, `FileTransferService.java` |
| **SEC-04** | Cao | **Tiếp nhận file thực thi thiếu cách ly & bảo vệ OS:** File `.exe`/script khi được chấp nhận trước đây lưu trực tiếp vào thư mục tải chung mà không tách ly và không vô hiệu hóa quyền thực thi / Mark-of-the-Web. | Áp dụng 3 chính sách phía Receiver (`WARN_AND_QUARANTINE`, `BLOCK_EXECUTABLES`, `SAFE_ALLOWLIST_ONLY`), đưa file rủi ro cao vào `Downloads/LanSync/Quarantine/`, tự động gỡ quyền thực thi **POSIX `0644`** (macOS/Linux) và gắn **Windows Mark-of-the-Web (`:Zone.Identifier`, `ZoneId=3`)** trên mọi file nhận được. | `FileReceivePolicy.java`, `FileSafety.java`, `FileTransferService.java` |
| **SEC-05** | Trung bình | **Thao túng tâm lý khi duyệt file & Spam `FILE_REQ`:** Hộp thoại duyệt file trước đây hiển thị giống nhau giữa `.txt` và `.exe`, không có rate-limit hay giới hạn dung lượng nhận tối đa. | Nâng cấp `SwingFileApprovalDialog`: banner cảnh báo đỏ, **cooldown 3 giây**, bắt buộc tick checkbox xác nhận, đặt **`Reject` làm nút mặc định**; bổ sung giới hạn dung lượng nhận mặc định `2 GiB` và sliding-window rate-limit (`10 FILE_REQ / 30s` theo `senderUuid`). | `SwingFileApprovalDialog.java`, `FileTransferPanel.java`, `FileTransferService.java` |
| **SEC-06** | Trung bình | **Chiếm quyền ghi đè Clipboard ngầm (Clipboard Hijacking & Flood):** `Auto-Overwrite` trước đây tự ghi đè clipboard hệ thống ngay cả khi peer có cảnh báo `IP_MISMATCH`/`NAME_IMPERSONATION` hoặc là peer lạ hoàn toàn, và không có rate-limit. | Luôn chặn tự động ghi đè OS clipboard khi có `SECURITY_WARNING` (`IP_MISMATCH` / `NAME_IMPERSONATION`), bổ sung tùy chọn **`Known LAN peers only`** (mặc định BẬT trên GUI — tin từ peer lạ chỉ hiện ở Preview), và rate-limit `15 CLIPBOARD_SYNC / 30s` mỗi `senderUuid`. | `ClipboardService.java`, `ClipboardPanel.java` |
| **SEC-07** | Trung bình | **Tiến trình ngầm (Zombie Process) & Ẩn trùng node trên cùng máy:** `MainFrame` thiếu shutdown hook, dùng non-daemon thread pool, và `PeerTablePanel` ẩn lặng lẽ các node chạy cùng máy khiến người dùng Windows dễ mở trùng 2 instance `Node-2` mà không phát hiện. | Dùng daemon thread pool, thêm `Runtime.addShutdownHook(...)` gửi `BYE` sạch, gọi `System.exit(0)` khi đóng cửa sổ GUI, và hiển thị bộ đếm `— N hidden` ngay trên checkbox `Hide nodes on this machine`. | `MainFrame.java`, `PeerTablePanel.java` |
| **SEC-08** | Cơ sở (đã có sẵn) | **Path Traversal, OOM Frame Bomb & Toàn vẹn file:** | Chặn `length < 0` hoặc `> 1 MiB` trước khi cấp phát mảng (`PacketFramer`); chuẩn hóa tên file 1 đoạn (`FileSafety.sanitizeFileName`); ghi tạm `.part` + kiểm tra `SHA-256` 1 lượt rồi mới `ATOMIC_MOVE` (`FileTransferService`). | `PacketFramer.java`, `FileSafety.java`, `FileTransferService.java` |

---

## 2. Các rủi ro bảo mật CÒN TỒN TẠI & Giới hạn phạm vi (Known Limitations)

Các điểm dưới đây **chưa được xử lý hoàn toàn** vì nằm ngoài phạm vi kiến trúc hiện tại (thuần Java 21, zero dependencies, minh bạch gói tin cho Wireshark). Cần nêu trung thực khi trình bày/triển khai thực tế:

1. **Không có mã hóa đầu cuối / TLS (Cleartext Payloads — Mức Cao trong môi trường không tin cậy):**
   * Toàn bộ nội dung `CLIPBOARD_SYNC` (có thể chứa mật khẩu, OTP, API key) và `FILE_CHUNK` truyền ở dạng **plaintext có ký số**, cố ý giữ nguyên để phân tích gói tin trên Wireshark theo yêu cầu môn học ([PROTOCOL.md](PROTOCOL.md)).
   * *Rủi ro:* Kẻ nghe lén trong cùng LAN (Wi-Fi mở / ARP spoofing) đọc được toàn bộ nội dung truyền qua mạng.
   * *Hướng nâng cấp cho môi trường production:* Bọc phiên TCP bằng TLS 1.3 hoặc thực hiện trao đổi khóa `X25519` + mã hóa `AES-256-GCM` gắn với danh tính `Ed25519`.
2. **Các khung dữ liệu phiên (`FILE_CHUNK`, `FILE_END`, `FILE_RESPONSE`, `FILE_CANCEL`, `PING`/`PONG`) không ký số từng gói:**
   * Chỉ `BEACON`, `BYE`, `CLIPBOARD_SYNC`, và `FILE_REQ` mang chữ ký `Ed25519`. Kẻ tấn công MITM chủ động trên LAN có thể chèn/sửa phản hồi `FILE_RESPONSE` hoặc giả mạo `PONG` để làm sai lệch chỉ số RTT. (Đối với `FILE_CHUNK`, việc sửa dữ liệu sẽ bị phát hiện nhờ kiểm tra `SHA-256`, nhưng kẻ tấn công MITM có thể sửa cả `FILE_END` nếu không có TLS).
3. **Khóa `Ed25519` tạm thời (Ephemeral) & Không có TOFU / PKI Pinning:**
   * Mỗi lần khởi động lại ứng dụng sẽ sinh cặp khóa mới và `nodeUuid` mới. Do đó hệ thống chưa thể nhớ danh tính dài hạn của một máy giữa các lần khởi động lại; kẻ tấn công vẫn có thể tạo keypair mới để giả danh một máy đã tắt.
4. **Tấn công Sybil xoay vòng khóa mới (Key-Rotation Peer Churn):**
   * Dù `IdentityVerifier` đã cô lập nonce theo từng `senderUuid` (`maxTrackedPeers = 256`), kẻ tấn công vẫn có thể liên tục tạo hàng nghìn cặp khóa `Ed25519` mới (mỗi cặp khóa là một `senderUuid` mới) để đẩy peer ít hoạt động khỏi bảng theo dõi.
   * *Hướng nâng cấp:* Bổ sung timestamp vào mọi gói tin có ký số và từ chối gói cũ hơn cửa sổ thời gian (ví dụ `±60s`, yêu cầu đồng bộ đồng hồ NTP trong LAN).
5. **Không có Antivirus Engine tích hợp (Giới hạn của kiểm tra Magic Bytes):**
   * Hệ thống **không thể phát hiện mã độc zero-day** hay mã độc ẩn trong:
     * File nén đặt mật khẩu (`.zip`, `.7z`, `.rar`).
     * File tài liệu hợp lệ chứa exploit/macro (`.pdf`, `.docm`, `.xlsm`).
     * Script thuần văn bản không có shebang `#!` (như `.bat`, `.ps1`, `.vbs`) nếu bị đổi đuôi sang `.txt`.
   * *Hướng nâng cấp:* Tích hợp bước gọi bộ quét AV cục bộ (`MpCmdRun.exe` của Microsoft Defender trên Windows hoặc `clamd`/`clamscan` của ClamAV trên Linux/macOS) ngay trên file `.part` trước bước `movePartToFinal`.
6. **Xác thực không có ở tầng UDP Discovery (`BEACON` flood):**
   * Xác minh chữ ký `Ed25519` trên UDP port `8888` tiêu tốn CPU; kẻ tấn công bắn hàng chục nghìn gói UDP rác hoặc gói ký hợp lệ từ nhiều khóa ảo có thể gây tải CPU cao hoặc làm phình `NeighborTable` (chưa giới hạn tổng số peer tối đa trong `NeighborTable`).
