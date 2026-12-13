# Builds procella-windows.exe (with WinFsp + Tray) and packages the Inno Setup installer.
$ErrorActionPreference = "Stop"

if (-not $env:LIBCLANG_PATH -and (Test-Path "C:\Program Files\LLVM\bin")) {
    $env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
}

Push-Location (Join-Path $PSScriptRoot "..")
try {
    Write-Host "==> Building procella-windows (release + winfsp-mount)..." -ForegroundColor Cyan
    cargo build -p procella-windows --release --features winfsp-mount
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (is procella-windows.exe still running?)" }

    Write-Host "==> Compiling Inno Setup installer..." -ForegroundColor Cyan
    iscc "windows\installer\procella.iss"
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

    $out = Get-ChildItem "dist\Procella-Setup-*.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($out) {
        $mb = [math]::Round($out.Length / 1MB, 2)
        Write-Host "==> Installer ready: $($out.FullName) ($mb MB)" -ForegroundColor Green
    }
} finally {
    Pop-Location
}
