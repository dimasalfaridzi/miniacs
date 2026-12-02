[CmdletBinding()]
param(
    [switch]$Race
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'env.ps1')

Push-Location -LiteralPath $projectRoot
try {
    Write-Host '=== Running gofmt check ==='
    $unformatted = & gofmt -l .
    if ($unformatted) {
        Write-Host $unformatted
        throw 'gofmt check failed: unformatted Go files detected.'
    }
    Write-Host 'gofmt clean.'

    Write-Host '=== Running go vet ./... ==='
    & go vet ./...
    if ($LASTEXITCODE -ne 0) {
        throw "go vet failed with exit code $LASTEXITCODE"
    }

    if ($Race) {
        Write-Host '=== Running go test -race ./... ==='
        & go test -race ./...
    } else {
        Write-Host '=== Running go test ./... ==='
        & go test ./...
    }
    if ($LASTEXITCODE -ne 0) {
        throw "go test failed with exit code $LASTEXITCODE"
    }
    Write-Host 'All tests passed.'
} finally {
    Pop-Location
}
