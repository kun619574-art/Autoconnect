$ErrorActionPreference = "Continue"

Write-Host "== Current Wi-Fi =="
netsh wlan show interfaces

Write-Host ""
Write-Host "== Config =="
if (Test-Path -LiteralPath "$PSScriptRoot\config.json") {
    $config = Get-Content -LiteralPath "$PSScriptRoot\config.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $secretPath = Join-Path $PSScriptRoot $config.credentials.password_dpapi_file
    [pscustomobject]@{
        target_ssid = $config.target_ssid
        wifi_auto_connect = $config.wifi.connect_when_disconnected
        wifi_connect_timeout_seconds = $config.wifi.connect_timeout_seconds
        wifi_connect_retry_interval_seconds = $config.wifi.connect_retry_interval_seconds
        username_configured = -not [string]::IsNullOrWhiteSpace($config.credentials.username)
        password_file = $config.credentials.password_dpapi_file
        password_file_exists = Test-Path -LiteralPath $secretPath
        loop_interval_seconds = $config.timeouts.loop_interval_seconds
        failure_interval_seconds = $config.timeouts.failure_interval_seconds
    } | Format-List

    Write-Host ""
    Write-Host "== Saved Wi-Fi Profiles =="
    netsh wlan show profiles

    if (-not [string]::IsNullOrWhiteSpace($config.target_ssid)) {
        Write-Host ""
        Write-Host "== Target Wi-Fi Profile =="
        netsh wlan show profiles name="$($config.target_ssid)"
    }
} else {
    Write-Host "config.json is missing"
}

Write-Host ""
Write-Host "== Scheduled Tasks =="
Get-ScheduledTask | Where-Object {
    $_.TaskName -match "DGUT|Autoconnect" -or
    $_.Actions.Execute -match "python|pythonw" -or
    $_.Actions.Arguments -match "autoconnect|campus_login|XiaoYuanWang"
} | ForEach-Object {
    $info = $_ | Get-ScheduledTaskInfo
    [pscustomobject]@{
        TaskName = $_.TaskName
        State = $_.State
        LastRunTime = $info.LastRunTime
        LastTaskResult = $info.LastTaskResult
        NextRunTime = $info.NextRunTime
        Execute = $_.Actions.Execute
        Arguments = $_.Actions.Arguments
    }
} | Format-List

Write-Host ""
Write-Host "== Python Processes =="
Get-CimInstance Win32_Process | Where-Object { $_.Name -match "python" } |
    Select-Object ProcessId,Name,CommandLine | Format-List

Write-Host ""
Write-Host "== Recent Autoconnect Log =="
if (Test-Path -LiteralPath "$PSScriptRoot\logs\autoconnect.log") {
    Get-Content -LiteralPath "$PSScriptRoot\logs\autoconnect.log" -Tail 80 -Encoding UTF8
} else {
    Write-Host "logs\autoconnect.log is missing"
}

Write-Host ""
Write-Host "== Failure Response Files =="
$failureDir = Join-Path $PSScriptRoot "logs\failures"
if (Test-Path -LiteralPath $failureDir) {
    Get-ChildItem -LiteralPath $failureDir -File |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 10 FullName,Length,LastWriteTime |
        Format-Table -AutoSize
} else {
    Write-Host "No failure response directory"
}
