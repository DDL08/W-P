# dev_acl.ps1 —— 不依赖 Sysinternals，直接打印设备对象 \\.\CrystalSysInfo 的 DACL（SDDL）
# 用法（管理员或标准用户均可，只要能在相应权限下打开设备）：
#   powershell -ExecutionPolicy Bypass -File dev_acl.ps1
# 说明：Get-ChildItem / icacls 对设备命名空间无效，必须打开句柄后调用 GetSecurityInfo。

$code = @"
using System;
using System.Runtime.InteropServices;

public static class DevAcl
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disp, uint flags, IntPtr tmpl);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern uint GetSecurityInfo(IntPtr h, int type, uint info,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr sd, uint rev, uint info, out IntPtr str, out uint len);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr h);
}
"@
Add-Type -TypeDefinition $code

$path  = '\\.\CrystalSysInfo'
# 注意：PowerShell 5.1 的十六进制字面量默认是 Int32，0xC0000000 / 0x80000000 会变成负数，
# 转 UInt32 会抛异常，所以这里直接写十进制：
#   0xC0000000 = 3221225472 (GENERIC_READ|GENERIC_WRITE)
#   0x80000000 = 2147483648 (GENERIC_READ)
#   0x00020000 = 131072     (READ_CONTROL)
$masks = @([uint32]3221225472, [uint32]2147483648, [uint32]131072)
$h = [IntPtr](-1)
$lastErr = 0
foreach ($m in $masks) {
    $h = [DevAcl]::CreateFileW($path, $m, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
    if ($h -ne [IntPtr](-1)) {
        Write-Host ("[+] CreateFileW ok, access mask = 0x{0:X8}" -f $m)
        break
    }
    $lastErr = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
}
if ($h -eq [IntPtr](-1)) {
    Write-Host ("[!] CreateFileW failed, Win32 error {0}" -f $lastErr)
    exit 1
}

$sd = [IntPtr]::Zero
$rc = [DevAcl]::GetSecurityInfo($h, 6, 4, [IntPtr]::Zero, [IntPtr]::Zero,
                                [IntPtr]::Zero, [IntPtr]::Zero, [ref]$sd)   # SE_KERNEL_OBJECT, DACL
if ($rc -ne 0) {
    Write-Host ("[!] GetSecurityInfo failed: {0}" -f $rc)
    [DevAcl]::CloseHandle($h) | Out-Null
    exit 1
}

$s = [IntPtr]::Zero
$len = [uint32]0
if ([DevAcl]::ConvertSecurityDescriptorToStringSecurityDescriptorW($sd, 1, 4, [ref]$s, [ref]$len)) {
    Write-Host ("DACL: " + [Runtime.InteropServices.Marshal]::PtrToStringUni($s))
} else {
    Write-Host "[!] ConvertSecurityDescriptorToStringSecurityDescriptor failed"
}
[DevAcl]::CloseHandle($h) | Out-Null
