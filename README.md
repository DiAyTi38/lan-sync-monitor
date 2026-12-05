# LAN Sync & Monitor (`LANP` v1)

Hệ thống khám phá dịch vụ LAN, giám sát độ trễ hai chiều, đồng bộ trạng thái cá nhân, đồng bộ Clipboard UTF-8 và truyền File phân mảnh `64 KB` kèm kiểm toàn vẹn `SHA-256`.

## Yêu cầu môi trường
- **Java 21 LTS** (`--release 21`)
- **Apache Maven 3.9+**
- **Java Swing thuần** (zero runtime dependencies)

## Kiến trúc & Giao thức
Xem đặc tả chi tiết định dạng nhị phân UDP (header 6 byte) & TCP (header 10 byte), danh tính tự chứng thực Ed25519, và quy tắc `PresenceStatus` tại [PROTOCOL.md](PROTOCOL.md).

## Build & Chạy thử

```bash
# Chạy toàn bộ 37 unit & integration tests
mvn test

# Đóng gói runnable JAR (target/lan-sync-monitor.jar)
mvn package -DskipTests
```

### Chế độ Giao diện (Java Swing)
Mở 2 cửa sổ trên cùng máy hoặc chạy trên 2 máy trong cùng mạng LAN:
```bash
java -jar target/lan-sync-monitor.jar Node-1
java -jar target/lan-sync-monitor.jar Node-2
```

### Chế độ CLI (Discovery + TTL 6s + Ping/Presence)
```bash
java -jar target/lan-sync-monitor.jar --cli Node-1
```
