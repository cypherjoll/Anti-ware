[CmdletBinding()]
param(
    [string]$PythonCommand = "python"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $repoRoot
$previousPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = if ($previousPythonPath) {
        (Join-Path $repoRoot "src") + [IO.Path]::PathSeparator + $previousPythonPath
    } else {
        Join-Path $repoRoot "src"
    }
    & $PythonCommand -m compileall -q src/antiware_ios tests
    if ($LASTEXITCODE -ne 0) { throw "compileall failed with exit code $LASTEXITCODE" }

    & $PythonCommand -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "unit tests failed with exit code $LASTEXITCODE" }

    & $PythonCommand -m antiware_ios validate-rules rules/example-rules.json
    if ($LASTEXITCODE -ne 0) { throw "rule validation failed with exit code $LASTEXITCODE" }

    & $PythonCommand -m antiware_ios --help
    if ($LASTEXITCODE -ne 0) { throw "CLI help failed with exit code $LASTEXITCODE" }

    if ((Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ".git")) {
        & git diff --check
        if ($LASTEXITCODE -ne 0) { throw "git diff --check failed with exit code $LASTEXITCODE" }
    }

    Write-Host "Quality gates passed. Review the full diff and coverage warnings before completing the iteration."
}
finally {
    $env:PYTHONPATH = $previousPythonPath
    Pop-Location
}
