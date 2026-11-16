# Mô phỏng T1110.001 Password Guessing. CHỈ chạy trên máy lab, PowerShell (Administrator).
# Sinh ra: 8 x 4625 (labuser, Sub_Status 0xC000006A), 5 x 4625 (ghostuser, 0xC0000064), rồi 1 x 4624 Logon Type 3.
# 8 lần sai < ngưỡng khóa 10 của lab, nên labuser không bị khóa.

$pw = Read-Host "Mat khau dung cua labuser"
net user labuser $pw /add 2>$null   # bỏ qua nếu tài khoản đã có

# Đoán sai mật khẩu tài khoản có thật
1..8 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:labuser "wrong$_" 2>$null }

# Thử tài khoản không tồn tại (giống dò tên người dùng)
1..5 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:ghostuser "wrong$_" 2>$null }

# Đăng nhập đúng
net use \\127.0.0.1\IPC$ /user:labuser $pw
net use * /delete /y
