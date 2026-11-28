# Builds Tarnish (release) if needed, then starts it in the mode you pick.
#
#   Tarnish.cmd                    ask: desktop app or command line
#   Tarnish.cmd gui [file]         desktop app, optionally opening a file
#   Tarnish.cmd cli                a terminal where `tarnish` works
#   Tarnish.cmd cli <args...>      run one tarnish command, e.g. `cli info app.exe`
param(
    [Parameter(Position = 0)][string]$Mode = '',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\release'
Set-Location $root

function Fail($msg) {
    Write-Host ""
    Write-Host "  $msg" -ForegroundColor Red
    Write-Host ""
    if (-not $Mode) { Read-Host "  Press Enter to close" | Out-Null }
    exit 1
}

# --- toolchain ---------------------------------------------------------------
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    if (Test-Path (Join-Path $cargoBin 'cargo.exe')) {
        $env:Path = "$cargoBin;$env:Path"
    } else {
        Fail "Rust isn't installed. Get it from https://rustup.rs (choose the MSVC toolchain), then run this again."
    }
}

# --- build -------------------------------------------------------------------
$gui = Join-Path $bin 'tarnish-gui.exe'
$cli = Join-Path $bin 'tarnish.exe'
if (-not (Test-Path $gui) -or -not (Test-Path $cli)) {
    Write-Host "  First build: compiling the decompiler engine takes a few minutes..." -ForegroundColor Cyan
}
& cargo build --release -q -p tarnish -p tarnish-gui
if ($LASTEXITCODE -ne 0) {
    Fail "Build failed. Make sure Visual Studio Build Tools with the C++ workload are installed."
}

# --- pick a mode -------------------------------------------------------------
if (-not $Mode) {
    Write-Host ""
    Write-Host "  Tarnish - a Rust-aware decompiler" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "    1  Desktop app"
    Write-Host "    2  Command line"
    Write-Host "    Q  Quit"
    Write-Host ""
    do {
        $choice = (Read-Host "  Choose").Trim().ToLower()
    } until ($choice -in '1', '2', 'q', 'gui', 'cli')
    $Mode = switch ($choice) { { $_ -in '1', 'gui' } { 'gui' } { $_ -in '2', 'cli' } { 'cli' } default { 'quit' } }
}

switch ($Mode.ToLower()) {
    'gui' {
        $guiArgs = @($Rest | Where-Object { $_ })
        if ($guiArgs.Count) { Start-Process -FilePath $gui -ArgumentList $guiArgs -WorkingDirectory $root }
        else { Start-Process -FilePath $gui -WorkingDirectory $root }
    }
    'cli' {
        if ($Rest.Count -and $Rest[0]) {
            & $cli @Rest
            exit $LASTEXITCODE
        }
        # An interactive shell with `tarnish` on PATH.
        $intro = @"
`$env:Path = '$bin;' + `$env:Path
Set-Location '$root'
Write-Host ''
Write-Host '  Tarnish command line. Try:' -ForegroundColor Cyan
Write-Host '    tarnish info      <file>'
Write-Host '    tarnish funcs     <file> -f text'
Write-Host '    tarnish decompile <file> <function>'
Write-Host '    tarnish traits    <file>'
Write-Host '    tarnish --help'
Write-Host ''
"@
        & powershell.exe -NoLogo -NoExit -Command $intro
    }
    'quit' { }
    default { Fail "Unknown mode '$Mode'. Use: gui, cli, or no argument to choose." }
}
