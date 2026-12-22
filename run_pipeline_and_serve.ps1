<#
PowerShell helper to run the CTI pipeline and start the Flask app.
Usage:
  .\run_pipeline_and_serve.ps1        # train, collect, preprocess, ingest, then serve
  .\run_pipeline_and_serve.ps1 -NoTrain  # skip training step
#>
param(
    [switch]$NoTrain
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

# Prefer the project-root virtual environment if present
$venvPython = Resolve-Path -LiteralPath "$scriptDir\..\.venv\Scripts\python.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.Path }
if ($venvPython) { $python = $venvPython } else { $python = "python" }

function Run-Command($label, [string[]]$commandArgs) {
    Write-Host "==> $label"
    & $python @commandArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Command failed: $label"
        exit $LASTEXITCODE
    }
}

if (-not $NoTrain) {
    Run-Command "Training model" @("train_model.py")
}

Run-Command "Collect OSINT feed" @("collector.py", "--input", "data/sample_osint.csv", "--output", "data/raw_data.csv")
Run-Command "Preprocess" @("preprocess.py")
Run-Command "Ingest into DB" @("ingest.py")

Write-Host "Pipeline completed. Starting Flask server (Ctrl+C to stop)..."
# Start the Flask app (blocking)
& $python app.py
