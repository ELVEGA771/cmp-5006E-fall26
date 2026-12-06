<#
.SYNOPSIS
    Windows PowerShell launcher for GradeAssist (forwards all arguments to quickstart.py).
.EXAMPLE
    .\scripts\quickstart.ps1
    .\scripts\quickstart.ps1 --mode hardened --open
    .\scripts\quickstart.ps1 --check
#>
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$QuickstartPy = Join-Path $ScriptDir "quickstart.py"

$PyCmd = $null
if (Get-Command python -ErrorAction SilentlyContinue) {
    $PyCmd = @("python")
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $PyCmd = @("py", "-3")
} else {
    Write-Error "Python 3.10+ was not found on PATH. Install Python from https://www.python.org/downloads/ and retry."
    exit 1
}

if ($PyCmd.Length -eq 2) {
    & $PyCmd[0] $PyCmd[1] $QuickstartPy @args
} else {
    & $PyCmd[0] $QuickstartPy @args
}
exit $LASTEXITCODE
