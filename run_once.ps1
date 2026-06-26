param(
    [switch]$DryRun,
    [switch]$VerboseLog,
    [switch]$IgnoreSsid
)

$ErrorActionPreference = "Stop"
$argsList = @("--once", "--config", "$PSScriptRoot\config.json")
if ($DryRun) { $argsList += "--dry-run" }
if ($VerboseLog) { $argsList += "--verbose" }
if ($IgnoreSsid) { $argsList += "--ignore-ssid" }

& python "$PSScriptRoot\autoconnect.py" @argsList
exit $LASTEXITCODE
