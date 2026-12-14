# Phát hiện Password Spraying trên Windows (MITRE ATT&CK T1110)

Dự án detection engineering xây trên home lab Splunk + Active Directory tự dựng.
Mình mô phỏng password guessing và password spraying vào một domain Windows, điều tra
cuộc tấn công dưới góc nhìn analyst SOC, rồi viết detection Splunk
nêu tên các tài khoản bị chiếm trong cảnh báo.

**Kỹ thuật:** T1110.001 (Password Guessing), T1110.003 (Password Spraying)

---

## Kiến trúc lab

| Máy | IP | Vai trò |
|------|-----|------|
| SPL01 | 192.168.48.20 | Splunk Enterprise (SIEM) |
| DC01 | 192.168.48.10 | Domain Controller — `lab.internal` (Windows Server 2025) |
| WS01 | 192.168.48.101 | Máy trạm trong domain (Windows 10) |
| Kali | 192.168.48.50 | Máy tấn công |

**Nguồn log:** Windows Security log, gửi về dạng XML qua Splunk Universal Forwarder.

**Tài khoản thử:** `alice`, `bob` (mật khẩu mạnh); `carol`, `dave` (chung một mật khẩu yếu);
`it.admin` (Domain Admin). Chính sách khóa: 10 lần sai / cửa sổ 10 phút.

```mermaid
flowchart LR
    Kali["Kali<br/>(attacker)"] -->|SMB / Kerberos| DC01["DC01<br/>lab.internal"]
    Kali -->|SMB| WS01["WS01<br/>(workstation)"]
    DC01 -->|UF: Security log| SPL01["SPL01<br/>Splunk"]
    WS01 -->|UF: Security| SPL01
```

![Nguồn log trong Splunk](screenshots/00-lab-hosts.png)

---

## Tấn công

> 📄 Các bước tái hiện đầy đủ ở [`ATTACK.md`](ATTACK.md).

**Password guessing (T1110.001)** — một tài khoản, nhiều mật khẩu, qua SMB:
```bash
nxc smb 192.168.48.101 -u alice -p passwords.txt
```

**Password spraying (T1110.003)** — một mật khẩu, nhiều tài khoản, nhắm vào DC:
```bash
nxc smb 192.168.48.10 -u users.txt -p 'Winter2026!' --continue-on-success
```
`carol` và `dave` đăng nhập thành công — hai tài khoản domain bị chiếm chỉ bằng một mật khẩu
đoán được.

![Password spray — carol và dave bị chiếm](screenshots/01-spray-nxc.png)

---

## Điều tra (quy trình analyst SOC)

Bắt đầu từ cảnh báo "nhiều lần đăng nhập thất bại", pivot theo IP nguồn để tách kẻ tấn công
khỏi hoạt động bình thường. Dấu hiệu là **một nguồn nhắm vào nhiều tài khoản khác nhau**:

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode IN (4624,4625) earliest=-60m
| eval src_ip=replace(IpAddress,"^::ffff:","")
| search src_ip!="127.0.0.1" src_ip!="::1" src_ip!="-"
| stats count, dc(TargetUserName) as distinct_accounts, values(TargetUserName) as accounts by src_ip
```

![Pivot theo IP nguồn — kẻ tấn công vs baseline](screenshots/02-investigation-sources.png)

Bước quan trọng nhất mà một L1 không được bỏ sót: **tìm các lần đăng nhập thành công từ IP
tấn công**, không chỉ nhìn các lần thất bại. `carol` và `dave` có `4624` Logon Type 3 từ
`192.168.48.50`.

![Timeline từ IP tấn công — các lần đăng nhập thành công](screenshots/03-timeline-success.png)

---

## Detection

Hai rule, mỗi rule bắt một dạng tấn công khác nhau

### R2 — Password Spraying (T1110.003)

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode IN (4624,4625) earliest=-15m
| eval src_ip=replace(IpAddress,"^::ffff:","")
| search src_ip!="127.0.0.1" src_ip!="::1" src_ip!="-"
| where NOT match(TargetUserName,"\$$") AND TargetUserName!="ANONYMOUS LOGON"
| eval outcome=if(EventCode=4624,"SUCCESS","fail")
| stats dc(TargetUserName) as accounts_total,
        values(eval(if(outcome="SUCCESS",TargetUserName,null()))) as COMPROMISED,
        count(eval(outcome="fail")) as fails by src_ip
| where accounts_total >= 5
```

**Vì sao đếm theo số tài khoản, không đếm theo số lần thất bại:** bản đầu của rule này đếm
số lần sai — nhưng spray càng **thành công** thì số lần sai càng ít (vì một số tài khoản trúng
ngay lần đầu), khiến rule yếu đi đúng lúc cần mạnh nhất. Đếm `dc(TargetUserName)` — số tài
khoản khác nhau bị đụng tới — không bị ảnh hưởng bởi việc có trúng hay không.

![Rule nêu tên các tài khoản bị chiếm](screenshots/04-detection.png)

Lưu thành scheduled alert (chạy mỗi 10 phút, cửa sổ 15 phút, throttle theo IP nguồn,
severity High).

### R1 — Password Guessing (T1110.001)

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4625 earliest=-15m latest=now
| eval src_ip=replace(IpAddress,"^::ffff:","")
| where src_ip!="127.0.0.1" AND src_ip!="::1" AND src_ip!="-"
| where isnotnull(TargetUserName) AND TargetUserName!=""
| stats count as fails by src_ip, TargetUserName
| where fails >= 6
```

Một tài khoản, nhiều lần sai, từ một nguồn — khác R2 ở chỗ chỉ nhắm một tài khoản nên không
dùng được cách đếm "số tài khoản bị đụng tới" ở trên.

**Đã kiểm chứng:** 8 lần guessing qua `nxc` vào tài khoản `alice` →
`fails=8`, khớp chính xác với số lần thử thật:

![R1 kiểm chứng — fails=8 khớp số lần thử thật](screenshots/05-r1-guessing-verified.png)

**Điều kiện lọc `TargetUserName` rỗng không phải tùy chọn.** Lúc test thật, `nxc` tự sinh
thêm một event 4625 có `TargetUserName` trống từ bước dò giao thức SMB *trước khi* thử mật
khẩu — khác hẳn 8 event guessing thật. Không lọc sẽ lẫn nhiễu do chính công cụ tấn công tạo
ra vào kết quả.

**Việc chưa làm:** chưa có rule riêng cho account lockout (4740) hay cho trường hợp
brute-force "sai nhiều rồi đúng".

---

## Bài học chính

- **IPv4 dạng IPv6-mapped.** DC ghi IP nguồn là `::ffff:192.168.48.50` — cả hai rule đều phải
  chuẩn hóa địa chỉ (`replace`) trước khi lọc, nếu không sẽ âm thầm bỏ sót.
- **Spray thành công làm giảm số lần thất bại** — lý do R2 đếm số tài khoản thay vì đếm số
  lần sai (xem phần Detection ở trên).
- **Audit policy tắt = 0 kết quả trông giống hệt "không có tấn công".** Gặp thật trong lab
  này: `auditpol /get /subcategory:"Logon"` trên WS01 từng là `No Auditing` — 8 lần guessing
  chạy thật nhưng Windows chưa từng ghi 4625. Splunk 0 event ở đây không có nghĩa "không có
  gì xảy ra" — phải xác minh tại nguồn (`Get-WinEvent` trực tiếp trên máy, `auditpol /get`)
  trước khi tin vào sự vắng mặt của log.
- **4740 (lockout) ghi trên domain controller, không phải máy bị tấn công** — cần nhớ khi làm
  tiếp rule lockout.

## Hạn chế

- Kẻ tấn công nằm trong mạng, nên đây là mô phỏng spraying nội bộ sau khi đã có chỗ đứng,
  không phải tấn công từ Internet.
- Chưa đo rule ở quy mô tấn công lớn hơn 8 lần (xem phụ lục về giả thuyết rate limiter).

## Mình học được gì

Đọc được log xác thực Windows từ đầu đến cuối, phân biệt guessing với spraying

---

## Phụ lục — Ghi chú nâng cao (tùy chọn)

Gồm các chi tiết phụ và ý tưởng chưa triển khai.

- **Event 4776 không có trường IP** — nó chỉ ghi tên máy nguồn (thường trống). Săn
  brute-force NTLM theo IP sẽ bỏ lọt 4776; phải tương quan với 4624/4625. Hai rule ở trên
  không dùng 4776 nên không bị ảnh hưởng, nhưng cần biết nếu mở rộng sang NTLM logging.
- **`NOT LogonType=5` khác `LogonType!=5`** — cái sau loại luôn các event không có trường
  LogonType (ví dụ 4768/4771), làm hẹp kết quả một cách âm thầm. Hai rule hiện tại không lọc
  theo LogonType nên không gặp bẫy này, nhưng là điều cần nhớ nếu thêm điều kiện đó sau này.
- **Giả thuyết rate limiter SMB chưa kiểm chứng đầy đủ:** bộ giới hạn tốc độ xác thực SMB có
  thể làm mất một phần event 4625 ở tốc độ cao. Ở quy mô đã test (8 lần dồn dập trong <1 giây)
  **không** quan sát thấy mất event nào — nhưng chưa test ở quy mô lớn hơn, nên không nên
  dùng giả thuyết này để hạ ngưỡng rule mà chưa tự kiểm chứng.
- **Ý tưởng tinh chỉnh chưa triển khai:** máy quản trị (jump host) và máy quét lỗ hổng xác
  thực tới nhiều tài khoản một cách hợp lệ, cần đưa vào allowlist nếu gặp báo nhầm; spray
  chậm (rải nhiều giờ để né cửa sổ 15 phút) cần một rule đồng hành với cửa sổ dài hơn — cả
  hai chưa được xây vì lab chưa có tình huống đó để test.
