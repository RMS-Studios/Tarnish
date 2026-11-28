# Starts Tarnish in the mode you pick, using the build that's already there.
# It only compiles when there's no build yet, or when you ask it to.
#
#   Tarnish.cmd                    ask: desktop app, command line, or rebuild
#   Tarnish.cmd gui [file]         desktop app, optionally opening a file
#   Tarnish.cmd cli                a terminal where `tarnish` works
#   Tarnish.cmd cli <args...>      run one tarnish command, e.g. `cli info app.exe`
#   Tarnish.cmd build              rebuild from the current source, then ask
param(
    [Parameter(Position = 0)][string]$Mode = '',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\release'
$gui = Join-Path $bin 'tarnish-gui.exe'
$cli = Join-Path $bin 'tarnish.exe'
Set-Location $root

function Fail($msg) {
    Write-Host ""
    Write-Host "  $msg" -ForegroundColor Red
    Write-Host ""
    if (-not $Mode) { Read-Host "  Press Enter to close" | Out-Null }
    exit 1
}

function Build {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
        if (Test-Path (Join-Path $cargoBin 'cargo.exe')) {
            $env:Path = "$cargoBin;$env:Path"
        } else {
            Fail "Rust isn't installed. Get it from https://rustup.rs (choose the MSVC toolchain), then run this again."
        }
    }
    if (-not (Test-Path $gui) -or -not (Test-Path $cli)) {
        Write-Host "  First build: compiling the decompiler engine takes a few minutes..." -ForegroundColor Cyan
    } else {
        Write-Host "  Rebuilding from the current source..." -ForegroundColor Cyan
    }
    $ErrorActionPreference = 'Continue'
    & cargo build --release -q -p tarnish -p tarnish-gui
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -ne 0) {
        Fail "Build failed. Make sure Visual Studio Build Tools with the C++ workload are installed."
    }
}

# The commit a build was made from, read from `tarnish --version`.
function BuildCommit {
    $v = & $cli --version 2>$null
    if ($v -match 'commit ([0-9a-f]{40})') { $Matches[1] } else { $null }
}

# The commit the source checkout is at (null if git isn't available).
function SourceCommit {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return $null }
    $c = git -C $root rev-parse HEAD 2>$null
    if ($LASTEXITCODE -eq 0) { "$c".Trim() } else { $null }
}

# --- make sure there's a build -------------------------------------------------
$rebuild = $Mode -ieq 'build'
if ($rebuild) { $Mode = '' }
if ($rebuild -or -not (Test-Path $gui) -or -not (Test-Path $cli)) {
    Build
}

# --- pick a mode ----------------------------------------------------------------
while (-not $Mode) {
    $built = BuildCommit
    $source = SourceCommit
    $when = (Get-Item $gui).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
    $label = if ($built) { $built.Substring(0, 7) } else { 'unknown commit' }
    Write-Host ""
    Write-Host "  Tarnish - a decompiler for Rust and Go" -ForegroundColor Cyan
    Write-Host "  build $label, compiled $when" -ForegroundColor DarkGray
    if ($built -and $source -and $built -ne $source) {
        Write-Host "  The source has moved on to $($source.Substring(0, 7)); press B to rebuild." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "    1  Desktop app"
    Write-Host "    2  Command line"
    Write-Host "    B  Rebuild from source"
    Write-Host "    Q  Quit"
    Write-Host ""
    do {
        $choice = (Read-Host "  Choose").Trim().ToLower()
    } until ($choice -in '1', '2', 'b', 'q', 'gui', 'cli', 'build')
    switch ($choice) {
        { $_ -in '1', 'gui' } { $Mode = 'gui' }
        { $_ -in '2', 'cli' } { $Mode = 'cli' }
        { $_ -in 'b', 'build' } { Build }   # then show the menu again
        default { $Mode = 'quit' }
    }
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
