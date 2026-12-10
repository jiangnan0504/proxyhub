param(
    [int]$IntervalMinutes = 5,
    [string]$TaskName = "ProxyHub Clash Probe"
)

$ErrorActionPreference = "Stop"
$runner = Join-Path $PSScriptRoot "run-clash-probe.ps1"
if (-not (Test-Path -LiteralPath $runner)) {
    throw "找不到 $runner"
}

$launcher = Join-Path $PSScriptRoot "run-clash-probe.pyw"
if (-not (Test-Path -LiteralPath $launcher)) {
    throw "找不到 $launcher"
}
$pythonw = Join-Path (Split-Path -Parent $PSScriptRoot) ".venv\Scripts\pythonw.exe"
if (-not (Test-Path -LiteralPath $pythonw)) {
    $pythonw = (Get-Command pythonw.exe -ErrorAction Stop).Source
}

$action = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$launcher`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration (New-TimeSpan -Days 3650)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Host "已创建计划任务：$TaskName（每 $IntervalMinutes 分钟）"
Write-Host "日志：$((Join-Path (Split-Path -Parent $PSScriptRoot) 'logs\clash-probe.log'))"
