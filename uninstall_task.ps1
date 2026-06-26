param(
    [string]$TaskName = "DGUT Autoconnect"
)

$ErrorActionPreference = "Stop"
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "任务计划已删除：$TaskName"
