# Phát hiện Brute Force (MITRE ATT&CK T1110) trên Windows bằng Splunk

Home lab SOC: mô phỏng tấn công đoán mật khẩu trên Windows 10, đưa log về Splunk, viết và **kiểm thử** rule phát hiện cho từng kiểu tấn công.

> **English summary.** A SOC home lab (Windows 10 with Sysmon and Splunk Universal Forwarder, Splunk Enterprise on Ubuntu) in which I simulated three brute-force scenarios — password guessing (T1110.001), password spraying (T1110.003) and account lockout — and wrote four SPL detections using sliding windows (`streamstats`). I tested every rule against every scenario in a detection matrix. Key findings: (1) a per-account rule returned **zero results** for password spraying, so I added a rule that counts distinct accounts per source; (2) an **audit-policy gap** (`Account Lockout` logged Success only) meant attempts against a locked account produced no Event 4625 until Failure auditing was enabled; (3) fixed time buckets (`bin`) missed an attack that straddled a bucket boundary; (4) per-field alert throttling in Splunk only works with the "For each result" trigger, verified through the REST API. Limitations: single host, loopback source, thresholds not tuned on a real baseline, no domain controller logs (4771/4776). The rest of this README is in Vietnamese.

**Kết quả chính**

- Mô phỏng 3 kịch bản: password guessing (T1110.001), password spraying (T1110.003) và khóa tài khoản.
- Viết 4 rule SPL bằng cửa sổ trượt (`streamstats`) và kiểm thử chéo trên cả 3 kịch bản (detection matrix 12 ô, có đối chứng cho mọi kết quả âm tính): mỗi rule báo đúng kiểu tấn công của nó và im lặng với kiểu khác.
- Phát hiện rule đếm theo tài khoản **bỏ sót hoàn toàn password spraying** (0 kết quả), nên bổ sung rule đếm số tài khoản khác nhau theo nguồn.
- Phát hiện và sửa một **lỗ hổng cấu hình audit**: lần thử đăng nhập vào tài khoản đang bị khóa không sinh log nào cho đến khi bật `Account Lockout: Failure`.
- 3 rule lưu thành alert Scheduled (2 đã báo thật); tìm và sửa lỗi cấu hình throttle, kiểm tra cấu hình bằng REST API của Splunk.

---

## 1. Môi trường lab

```mermaid
flowchart LR
  subgraph Host["Máy thật · VMware · 24 GB RAM"]
    subgraph W["Windows 10 Pro VM"]
      S["Sysmon"]
      E["Windows Event Log: Security, PowerShell"]
      UF["Splunk Universal Forwarder"]
      S --> UF
      E --> UF
    end
    subgraph U["Ubuntu VM"]
      SP["Splunk Enterprise"]
    end
    UF --> SP
  end
```

- Nguồn log chính: `WinEventLog:Security` (4624, 4625, 4740, 4767), thêm Sysmon và PowerShell Operational.
- Chính sách khóa tài khoản: 10 lần sai trong 10 phút thì khóa 10 phút (`net accounts`).
- Tấn công chạy ngay trên máy Windows nhắm vào `\\127.0.0.1\IPC$`, nên nguồn trong log là loopback. Giờ trong tài liệu là giờ Splunk hiển thị (UTC+7).

## 2. Phạm vi ATT&CK

| Kỹ thuật | Dấu vết trong log | Rule |
|---|---|---|
| T1110.001 Password Guessing | Nhiều 4625 trên **một** tài khoản trong thời gian ngắn | R1 |
| T1110.003 Password Spraying | 4625 trên **nhiều** tài khoản từ một nguồn, mỗi tài khoản ít lần | R2 |
| T1110 → T1078 Valid Accounts | Chuỗi 4625 rồi 4624 thành công từ cùng nguồn | R4 |
| Hệ quả: khóa tài khoản | Event 4740 | R3 |

T1110.002 (Password Cracking) diễn ra offline trên hash đã đánh cắp nên không sinh 4625, nằm ngoài phạm vi lab.

## 3. Mô phỏng tấn công

| Script | Kịch bản | Log sinh ra |
|---|---|---|
| [`00_bat_audit.ps1`](simulation/00_bat_audit.ps1) | Bật audit cần thiết | |
| [`01_password_guessing.ps1`](simulation/01_password_guessing.ps1) | 8 lần sai `labuser`, 5 lần thử `ghostuser` (không tồn tại), rồi đăng nhập đúng | 13 × 4625, 1 × 4624 |
| [`02_password_spraying.ps1`](simulation/02_password_spraying.ps1) | 2 mật khẩu sai thử lên 10 tài khoản, xen kẽ từng vòng | 20 × 4625 |
| [`03_khoa_tai_khoan.ps1`](simulation/03_khoa_tai_khoan.ps1) | 10 lần sai gây khóa, thử thêm khi đang khóa, rồi mở khóa | 10 × 4625, 1 × 4740, 4 × 4625 `0xC0000234`, 1 × 4767 ([kết quả chạy thử](screenshots/23-script-03-kiem-thu.png)) |

Cách đọc `Sub_Status` của 4625: `0xC000006A` = tài khoản có tồn tại, sai mật khẩu; `0xC0000064` = tài khoản không tồn tại. `Failure_Reason` không phân biệt được hai trường hợp này.

## 4. Rule phát hiện

| Rule | Phát hiện | Logic | File |
|---|---|---|---|
| **R1** | Password guessing | ≥ 5 lần 4625 trên cùng tài khoản trong 5 phút | [`R1`](detections/R1_password_guessing_theo_tai_khoan.spl) |
| **R2** | Password spraying | ≥ 5 tài khoản khác nhau bị sai từ cùng nguồn trong 10 phút | [`R2`](detections/R2_password_spraying_theo_nguon.spl) |
| **R3** | Tài khoản bị khóa | Mỗi Event 4740 | [`R3`](detections/R3_tai_khoan_bi_khoa_4740.spl) |
| **R4** | Sai nhiều lần rồi thành công | Tại mỗi 4624 Type 3, nhìn ngược 5 phút: cùng nguồn đã có ≥ 5 lần 4625; mức `high` nếu có tài khoản không tồn tại | [`R4`](detections/R4_sai_nhieu_lan_roi_thanh_cong.spl) |

Cả bốn rule dùng `streamstats time_window` (cửa sổ trượt) thay vì `bin` (cửa sổ cố định); lý do ở phát hiện 3.

## 5. Kiểm thử: detection matrix

Mỗi rule được chạy trên khung thời gian của từng kịch bản.

| | Guessing (07/11, 23:00–23:10) | Spraying (13/11, 22:30–22:40) | Khóa tài khoản (09/11, 12:50–12:53) |
|---|---|---|---|
| **R1** theo tài khoản | **Báo**: `labuser` 8 lần, `ghostuser` 5 lần | Không báo (0 kết quả) | **Báo**: `labuser` 14 lần, 4 lần thử khi đang khóa |
| **R2** theo nguồn | Không báo (0 kết quả) | **Báo**: 1 nguồn, 10 tài khoản, 20 lần | Không báo (chỉ 1 tài khoản) |
| **R3** Event 4740 | Không báo (không có 4740) | Không báo (không có 4740) | **Báo**: 4740 lúc 12:51:25 |
| **R4** sai rồi thành công | **Báo**: 23:05:13, `labuser`, 13 lần sai, `high` | Không báo (không có đăng nhập Type 3 thành công) | Không báo (không có đăng nhập Type 3 thành công) |

**Đối chứng cho các ô "Không báo":** một rule ra 0 kết quả chỉ có ý nghĩa khi khung thời gian có dữ liệu. Đếm event theo `EventCode` trong từng khung:

| Khung | 4625 | 4740 | 4624 |
|---|---|---|---|
| Khóa tài khoản (09/11, 12:50–12:53) | 14 | 1 | 1 |
| Spraying (13/11, 22:30–22:40) | 20 | 0 | 10 |

Các lần 4624 không được giải thích bởi kịch bản (spraying toàn mật khẩu sai; khi đang khóa, cả mật khẩu đúng cũng bị từ chối), nên đã kiểm tra trước khi kết luận R4 đúng. Cả 11 lần đều là `SYSTEM`, **Logon Type 5** (dịch vụ), không có địa chỉ nguồn. Ở khung spraying chúng rải đều từ 22:30:11 đến 22:39:30, không trùng với đợt spraying (22:35:06–22:36:12), nên con số 10 trùng với 10 tài khoản chỉ là ngẫu nhiên. R4 chỉ xét 4624 Type 3, nên việc R4 im lặng là đúng.

<details>
<summary>Ảnh bằng chứng</summary>

R1 trên guessing và trên spraying:

![R1 guessing](screenshots/04-r1-guessing-bao.png)
![R1 spraying](screenshots/05-r1-spray-im-lang.png)

R2 trên spraying và trên guessing:

![R2 spraying](screenshots/06-r2-spray-bao.png)
![R2 guessing](screenshots/07-r2-guessing-im-lang.png)

R1 trên đợt khóa tài khoản, R3 (4740), R4:

![R1 khóa](screenshots/08-r1-lockout-bao.png)
![R3](screenshots/09-r3-4740.png)
![R4](screenshots/10-r4-sai-roi-thanh-cong.png)

Các ô "Không báo" còn lại (R2 trên đợt khóa, R3 trên spraying, R4 trên spraying và đợt khóa):

![R2 khóa](screenshots/14-r2-lockout-im-lang.png)
![R3 spraying](screenshots/15-r3-spray-im-lang.png)
![R4 spraying](screenshots/16-r4-spray-im-lang.png)
![R4 khóa](screenshots/17-r4-lockout-im-lang.png)

Đối chứng và kiểm tra các lần 4624:

![Đối chứng khóa](screenshots/18-doi-chung-lockout.png)
![Đối chứng spraying](screenshots/19-doi-chung-spray.png)
![4624 nền khung spraying](screenshots/20-4624-nen-spray.png)
![4624 nền khung khóa](screenshots/21-4624-nen-lockout.png)

</details>

**Đọc ma trận:**
- R1 và R2 bổ sung cho nhau: tổng số event của guessing (13) và spraying (20) gần ngang nhau, nhưng **hình dạng** khác hẳn. Phân biệt bằng độ rộng (số tài khoản khác nhau), không phải số lần thử.
- R1 báo lúc lần sai thứ 5 (23:02:03), sớm hơn R4 khoảng 3 phút (R4 phải chờ 4624 lúc 23:05:13), tức là trước khi kẻ tấn công đăng nhập được.
- Lần chạy kiểm thử R1 trên guessing và spraying dùng bản rút gọn (bỏ cột `locked_attempts`); logic đếm giống file R1.

## 6. Phát hiện chính

### 6.1. Lỗ hổng audit: tài khoản bị khóa thì log im lặng

Dự đoán: mỗi lần thử đăng nhập vào tài khoản đang khóa sinh một 4625. Thực tế với cấu hình ban đầu: **không sinh event nào**.

- `Account Lockout` chỉ bật Success.
- Đợt khóa lúc 12:21: sau lần sai thứ 10 và Event 4740 (12:21:54) không có 4625 nào cho đến khi mở khóa (4767, 12:24:36), dù đã thử thêm 4 lần trong lúc khóa (3 mật khẩu sai, 1 mật khẩu đúng). Log vẫn về bình thường, nên không phải lỗi forwarder.
- **Sửa:** bật `Account Lockout: Failure`. Đợt 12:50 cho thấy 4 × 4625 với `Status 0xC0000234` (tài khoản đang khóa), khớp 4 lần thử.

![Audit trước khi sửa](screenshots/01-audit-truoc-khi-sua.png)
![Không có 4625 khi đang khóa](screenshots/02-khoa-khong-co-4625.png)
![Có 4625 0xC0000234 sau khi sửa](screenshots/03-khoa-sau-khi-sua.png)

Bài học: kiểm tra độ phủ của log bằng cách chủ động thử, không chỉ tin vào việc "đã bật audit". Rule chỉ tốt bằng log nó đọc.

### 6.2. Rule đếm theo tài khoản mù với password spraying

Mỗi tài khoản trong đợt spraying chỉ bị thử 2 lần, dưới ngưỡng 5 của R1, nên R1 cho **0 kết quả** dù có 20 lần đăng nhập sai. Đã bổ sung R2: đếm `dc(target_user)` theo `Source_Network_Address`. Kiểm chứng ở detection matrix.

### 6.3. Cửa sổ cố định bỏ sót tấn công nằm vắt qua ranh giới

Bản rule đầu tiên dùng `bin _time span=5m` cho **0 kết quả** dù có 13 lần sai rồi 1 lần đúng: 13 lần sai rơi vào ô 23:00–23:05, lần đúng lúc 23:05:13 rơi sang ô kế tiếp. Đổi sang `streamstats time_window=5m` thì bắt được.

Cùng lý do, khung tìm của alert (15 phút) được đặt dài hơn chu kỳ chạy (5 phút), còn `streamstats` vẫn đếm trong 5 phút.

![bin bỏ sót](screenshots/11-cua-so-co-dinh-bo-sot.png)

### 6.4. Throttle theo trường cần Trigger "For each result"

Alert ban đầu đặt Trigger "Once" nên Splunk áp throttle cho cả alert (`alert.suppress.fields` rỗng khi kiểm tra bằng REST). Hệ quả: một lần báo cho tài khoản A chặn cảnh báo cho tài khoản B trong 15 phút. Đổi sang "For each result" và chọn trường thì REST cho `target_user` (R1) và `locked_user` (R3).

Throttle cũng làm chậm cảnh báo thật: lượt khóa lúc 13:35:46 chỉ được báo lúc 13:45 vì throttle của lần báo 13:25 chưa hết (`scheduler.log`).

![Cấu hình alert](screenshots/12-cau-hinh-alert.png)
![REST sau khi sửa](screenshots/13-rest-throttle.png)

## 7. Cấu hình alert

| | R1 | R2 | R3 |
|---|---|---|---|
| Loại | Scheduled, cron `*/5 * * * *` | Scheduled, cron `*/5 * * * *` | Scheduled, cron `*/5 * * * *` |
| Khung tìm | 15 phút | 15 phút | 15 phút |
| Trigger | Số kết quả > 0, For each result | như R1 | như R1 |
| Throttle | 15 phút theo `target_user` | 15 phút theo `Source_Network_Address` | 15 phút theo `locked_user` |
| Severity | Medium | Medium | High |
| Đã báo thật | 09/11 lúc 13:25 và 13:40 | Chưa (lưu ngày 16/11, sau các đợt mô phỏng) | 09/11 lúc 13:25 và 13:45 |

R4 mới được kiểm thử dạng query, chưa lưu thành alert.

Tên alert trong Splunk khác số thứ tự trong README: R1 là "T1110 - Rule 3", R2 là "T1110 - Rule 5", R3 là "T1110 - Rule 4".

![Cấu hình 3 alert qua REST](screenshots/22-rest-3-alert.png)

## 8. Điều tra khi alert báo

- `first_seen` của R1 và R2 là **lúc chạm ngưỡng**, không phải lúc bắt đầu tấn công (đợt spraying bắt đầu 22:35:06, R2 ghi 22:35:16). Phải lùi lại tìm event đầu tiên.
- 4625 rồi 4624 là dấu hiệu ưu tiên cao nhưng **chưa phải bằng chứng xâm nhập**: người dùng quên rồi nhớ ra mật khẩu cũng cho ra đúng chuỗi này. Cần thêm: nguồn có lạ không, tài khoản làm gì sau đó (4688, Sysmon Event 1, 4672), giờ đăng nhập có bất thường so với baseline không.
- 4624 không phải lúc nào cũng là người đăng nhập: trong lab có `SYSTEM` Logon Type 5 (dịch vụ) xuất hiện 10 lần trong khoảng 9 phút. Khi điều tra luôn lọc theo `Logon_Type` và tài khoản.
- False positive hay gặp: người dùng gõ sai, ổ đĩa mạng hoặc tác vụ nền còn lưu mật khẩu cũ, service account đổi mật khẩu, nhiều người dùng chung một IP (NAT, VPN, terminal server), máy quét lỗ hổng.

## 9. Giới hạn

- Một máy, nguồn tấn công là loopback: chưa kiểm tra rule với IP nguồn thật. Mọi event cùng nguồn `127.0.0.1` nên R2 trong lab không phân biệt được các nguồn khác nhau.
- Ngưỡng (5 lần, 5 tài khoản) chọn sau khi xem dữ liệu tấn công của chính lab; chưa đo baseline và tỷ lệ false positive thật.
- Chỉ đọc log cục bộ. Trên domain, đăng nhập thất bại còn ghi ở Domain Controller (4771 Kerberos, 4776 NTLM), chưa được bao phủ.
- Có thể né rule: tấn công chậm (lần thử cũ rơi khỏi cửa sổ), xoay nhiều IP nguồn.
- Khi Splunk ngừng thì alert không chạy; chưa có alert giám sát việc log ngừng về.

## 10. Hướng phát triển

- Thêm máy Kali để tấn công từ IP thật; nhóm R1 theo cả tài khoản và nguồn.
- Dựng Active Directory để phủ 4771/4776 trên Domain Controller.
- Alert giám sát sức khỏe: báo khi không có log Security trong 15 phút.

## Cấu trúc repo

```
├── README.md
├── detections/    4 rule SPL (R1–R4)
├── simulation/    script PowerShell bật audit và mô phỏng 3 kịch bản
└── screenshots/   ảnh bằng chứng từ Splunk
```

Chỉ chạy các script trên máy lab của bạn.

## Tham khảo

- MITRE ATT&CK: [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- Microsoft Learn: tài liệu Event 4625, 4624, 4740
