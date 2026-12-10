$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    $python = "python"
}
$logDir = Join-Path $root "logs"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$log = Join-Path $logDir "clash-probe.log"
$utf8 = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::OutputEncoding = $utf8
} catch {
}
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
function Write-ProbeLog([string]$text) {
    [System.IO.File]::AppendAllText($log, $text + "`r`n", $utf8)
}
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Write-ProbeLog "[$timestamp] start clash probe"
try {
    $output = & $python (Join-Path $PSScriptRoot "clash_probe.py") 2>&1 | Out-String
    if ($output.Trim()) {
        Write-ProbeLog $output.TrimEnd()
    }
    $code = $LASTEXITCODE
} catch {
    Write-ProbeLog ($_ | Out-String).TrimEnd()
    $code = 1
}
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Write-ProbeLog "[$timestamp] done, exit code $code`r`n"
exit $code
