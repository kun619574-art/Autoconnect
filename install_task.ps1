param(
    [string]$TaskName = "DGUT Autoconnect",
    [int]$IntervalMinutes = 3
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath "$PSScriptRoot\config.json")) {
    & python "$PSScriptRoot\autoconnect.py" --init-config --config "$PSScriptRoot\config.json"
}

$config = Get-Content -LiteralPath "$PSScriptRoot\config.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$secretPath = Join-Path $PSScriptRoot $config.credentials.password_dpapi_file
if ([string]::IsNullOrWhiteSpace($config.credentials.username) -or -not (Test-Path -LiteralPath $secretPath)) {
    throw "Credentials are not configured. Run setup_credentials.ps1 first."
}
if (-not [string]::IsNullOrWhiteSpace($config.target_ssid)) {
    & netsh wlan set profileparameter name="$($config.target_ssid)" connectionmode=auto | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Could not set Wi-Fi profile '$($config.target_ssid)' to auto-connect. The runtime script will still try to connect it."
    }
}

$python = (Get-Command python -ErrorAction Stop).Source
$pythonw = Join-Path (Split-Path $python -Parent) "pythonw.exe"
if (-not (Test-Path -LiteralPath $pythonw)) {
    throw "pythonw.exe was not found next to python.exe. Refusing to install a visible-console background task."
}
$python = $pythonw
$script = Join-Path $PSScriptRoot "autoconnect.py"
$config = Join-Path $PSScriptRoot "config.json"
$argument = "`"$script`" --once --config `"$config`""

$action = New-ScheduledTaskAction -Execute $python -Argument $argument -WorkingDirectory $PSScriptRoot
$logonTrigger = New-ScheduledTaskTrigger -AtLogOn
$repeatTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration (New-TimeSpan -Days 3650)
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -Hidden `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger @($logonTrigger, $repeatTrigger) `
    -Settings $settings `
    -Description "Automatically authenticates DGUT campus Wi-Fi captive portal." `
    -Force `
    -ErrorAction Stop | Out-Null

Write-Host "Scheduled task installed: $TaskName. It runs at logon and every $IntervalMinutes minutes."
