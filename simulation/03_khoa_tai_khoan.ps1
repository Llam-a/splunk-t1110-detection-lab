# Mô phỏng khóa tài khoản. CHỈ chạy trên máy lab, PowerShell (Administrator).
# Viết lại từ các bước đã chạy ngày 09/11/2026; đã chạy thử lại ngày 16/11/2026.
# Cần: lockout policy 10/10/10 (kiểm tra bằng `net accounts`) và đã chạy 00_bat_audit.ps1.
# Kết quả chạy thử 16/11/2026 trong Splunk: 10 x 4625 (Status 0xC000006D), 1 x 4740 (khóa),
#   4 x 4625 Status 0xC0000234 (thử khi đang khóa), 1 x 4767 (mở khóa).
# Lỗi của net use bị ẩn (2>$null) nên hai vòng lặp không in gì ra màn hình; đó là bình thường.
# Lưu ý: KHÔNG ghi mật khẩu vào câu lệnh. Khi PowerShell hỏi, gõ mật khẩu vào dấu nhắc.
#   Mật khẩu viết trong câu lệnh sẽ bị ghi lại bởi Script Block Logging (Event 4104).

$pw = Read-Host "Mat khau dung cua labuser"

# 10 lần sai: lần thứ 10 gây khóa
1..10 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:labuser "wrong$_" 2>$null; Start-Sleep 2 }

# Thử khi đang khóa: net use báo lỗi 1909, kể cả khi dùng mật khẩu đúng
1..3 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:labuser "locked$_" 2>$null; Start-Sleep 2 }
net use \\127.0.0.1\IPC$ /user:labuser $pw

# Mở khóa
net user labuser /active:yes
net use * /delete /y
