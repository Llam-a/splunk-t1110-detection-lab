# Bật các log Windows cần cho lab. CHỈ chạy trên máy lab, PowerShell (Administrator).

# Đăng nhập thành công và thất bại -> Event 4624 / 4625
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

# Tạo tiến trình -> Event 4688, kèm command line
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdline_Enabled /t REG_DWORD /d 1 /f

# PowerShell Script Block Logging -> Event 4104
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

# Account Lockout: phải bật cả Failure.
# Phát hiện trong lab: nếu chỉ bật Success, các lần thử vào tài khoản ĐANG BỊ KHÓA không sinh Event 4625.
cmd /c 'auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable'

# Kiểm tra lại
auditpol /get /category:"Logon/Logoff"
