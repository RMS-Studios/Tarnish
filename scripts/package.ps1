# Builds a release package of Tarnish, named after the commit it was built from.
#
#   scripts\package.ps1 [-OutDir target\dist] [-NoBuild]
#
# Produces, in OutDir:
#   Tarnish-<short>-windows-x64\      the app, ready to run
#   Tarnish-<short>-windows-x64.zip   the same, zipped
#   build.json                        what this build is; the update check reads it
#
# Used by .github/workflows/release.yml, and runnable locally to try a package.
param(
    [string]$OutDir = 'target\dist',
    [switch]$NoBuild
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:TARNISH_NO_UPDATE_CHECK = '1'

# --- which commit ---------------------------------------------------------------
$commit = if ($env:GITHUB_SHA) { $env:GITHUB_SHA } else { (git rev-parse HEAD).Trim() }
$short = $commit.Substring(0, 7)
$commitTime = [int64](git log -1 --format=%ct $commit).Trim()
$date = [DateTimeOffset]::FromUnixTimeSeconds($commitTime).UtcDateTime.ToString('yyyy-MM-dd')
$repo = if ($env:GITHUB_REPOSITORY) { $env:GITHUB_REPOSITORY } else { 'RMS-Studios/Tarnish' }
$name = "Tarnish-$short-windows-x64"
$tag = "build-$short"
$title = "Tarnish $short ($date)"

# --- build ------------------------------------------------------------------------
if (-not $NoBuild) {
    $env:TARNISH_COMMIT = $commit
    $env:TARNISH_COMMIT_TIME = "$commitTime"
    # cargo reports progress on stderr; judge it by its exit code instead.
    $ErrorActionPreference = 'Continue'
    cargo build --release -p tarnish -p tarnish-gui
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}
$stamp = (& target\release\tarnish.exe --version)
if ($stamp -notmatch [regex]::Escape($commit)) {
    throw "the built tarnish.exe says '$stamp', not commit $commit; rebuild without -NoBuild"
}

# --- assemble -----------------------------------------------------------------------
$out = Join-Path $root $OutDir
$dir = Join-Path $out $name
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Force $dir, "$dir\engine" | Out-Null

Copy-Item target\release\tarnish.exe, target\release\tarnish-gui.exe $dir
Copy-Item -Recurse engine\specs "$dir\engine\specs"
Copy-Item engine\LICENSE, engine\NOTICE "$dir\engine"
Copy-Item LICENSE, NOTICE, README.md $dir
# Batch files need CRLF line endings, whatever the checkout has.
$launcher = [IO.File]::ReadAllText("$root\packaging\Tarnish.cmd") -replace "`r?`n", "`r`n"
[IO.File]::WriteAllText("$dir\Tarnish.cmd", $launcher, (New-Object System.Text.ASCIIEncoding))

# Compile the processor specs now, so the first decompile doesn't wait for it.
$env:TARNISH_HOME = $dir
$ErrorActionPreference = 'Continue'
& "$dir\tarnish.exe" prepare-specs 2>&1 | Out-Null
$ErrorActionPreference = 'Stop'
if ($LASTEXITCODE -ne 0) { throw 'preparing specs failed' }
Remove-Item Env:TARNISH_HOME

# --- describe -----------------------------------------------------------------------
$build = [ordered]@{
    commit      = $commit
    short       = $short
    commit_time = $commitTime
    date        = $date
    title       = $title
    tag         = $tag
    url         = "https://github.com/$repo/releases/tag/$tag"
    asset       = "$name.zip"
}
$json = $build | ConvertTo-Json
[IO.File]::WriteAllText("$out\build.json", $json, (New-Object System.Text.UTF8Encoding($false)))
[IO.File]::WriteAllText("$dir\build.json", $json, (New-Object System.Text.UTF8Encoding($false)))

$zip = Join-Path $out "$name.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path $dir -DestinationPath $zip

Write-Host "packaged $title"
Write-Host "  $zip"
Write-Host "  $out\build.json"

# Hand the details to the release workflow.
if ($env:GITHUB_OUTPUT) {
    "tag=$tag", "title=$title", "zip=$zip", "json=$out\build.json", "short=$short" |
        Add-Content -Path $env:GITHUB_OUTPUT -Encoding utf8
}
