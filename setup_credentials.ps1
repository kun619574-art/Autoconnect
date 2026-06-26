param(
    [string]$ConfigPath = "$PSScriptRoot\config.json",
    [string]$SecretPath = "$PSScriptRoot\secrets\password.txt"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    & python "$PSScriptRoot\autoconnect.py" --init-config --config $ConfigPath
}

$username = Read-Host "Campus username"
$password = Read-Host "Campus password" -AsSecureString

$secretDir = Split-Path -Parent $SecretPath
New-Item -ItemType Directory -Force -Path $secretDir | Out-Null
$password | ConvertFrom-SecureString | Set-Content -LiteralPath $SecretPath -Encoding UTF8

$config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $config.credentials) {
    $config | Add-Member -MemberType NoteProperty -Name credentials -Value ([pscustomobject]@{})
}
$config.credentials.username = $username
$relativeSecret = Resolve-Path -LiteralPath $SecretPath
$relativeRoot = Resolve-Path -LiteralPath $PSScriptRoot
if ($relativeSecret.Path.StartsWith($relativeRoot.Path)) {
    $config.credentials.password_dpapi_file = $relativeSecret.Path.Substring($relativeRoot.Path.Length).TrimStart("\")
} else {
    $config.credentials.password_dpapi_file = $relativeSecret.Path
}

$config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
Write-Host "Credentials saved. Password is encrypted with Windows DPAPI for the current user."
