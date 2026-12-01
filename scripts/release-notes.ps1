# Writes the notes for a release to a Markdown file:
#   - what's new: the "Unreleased" section of CHANGELOG.md
#   - the commits since the previous release (build-* tag)
#   - how to install, and a link to the full diff
#
#   scripts\release-notes.ps1 -Out notes.md [-Commit <sha>] [-Repo owner/name]
#
# Used by .github/workflows/release.yml; run it locally to preview the notes.
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Commit = '',
    [string]$Repo = ''
)
$ErrorActionPreference = 'Stop'
# .NET file calls don't follow Set-Location, so pin -Out to the caller's folder
# now. Paths go through Join-Path: this runs on Windows and Linux runners.
if (-not [IO.Path]::IsPathRooted($Out)) { $Out = Join-Path (Get-Location).Path $Out }
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $Commit) { $Commit = if ($env:GITHUB_SHA) { $env:GITHUB_SHA } else { (git rev-parse HEAD).Trim() } }
if (-not $Repo) { $Repo = if ($env:GITHUB_REPOSITORY) { $env:GITHUB_REPOSITORY } else { 'RMS-Studios/Tarnish' } }
$short = $Commit.Substring(0, 7)

# --- what's new, from CHANGELOG.md ----------------------------------------------
$changes = ''
if (Test-Path CHANGELOG.md) {
    $text = [IO.File]::ReadAllText((Join-Path $root 'CHANGELOG.md')) -replace "`r`n", "`n"
    $m = [regex]::Match($text, '(?ms)^## Unreleased[^\n]*\n(.*?)(?=^## |\z)')
    if ($m.Success) {
        # Demote headings one level so they sit under the release's own heading.
        $changes = ($m.Groups[1].Value.Trim() -replace '(?m)^### ', '#### ')
    }
}

# --- commits since the last release -----------------------------------------------
$prev = git tag --list 'build-*' --sort=-creatordate --merged $Commit 2>$null |
    Where-Object { $_ -ne "build-$short" } | Select-Object -First 1
$range = if ($prev) { "$prev..$Commit" } else { $Commit }
$commits = git log --first-parent --no-merges --format='- %s (%h)' $range 2>$null | Select-Object -First 50

# --- assemble -----------------------------------------------------------------------
$sb = New-Object System.Text.StringBuilder
if ($changes) {
    [void]$sb.AppendLine("## What's new")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine($changes)
    [void]$sb.AppendLine()
}
[void]$sb.AppendLine('## Download')
[void]$sb.AppendLine()
[void]$sb.AppendLine("- **Windows:** download ``Tarnish-$short-windows-x64.zip``, unzip it anywhere and run ``Tarnish.cmd`` to choose the desktop app or the command line.")
[void]$sb.AppendLine("- **Linux:** download ``Tarnish-$short-linux-x64.tar.gz``, extract it (``tar xzf``) and run ``./tarnish.sh``.")
[void]$sb.AppendLine()
[void]$sb.AppendLine("x64 only; nothing to install.")
[void]$sb.AppendLine()
if ($commits) {
    [void]$sb.AppendLine($(if ($prev) { "## Commits since $prev" } else { '## Commits' }))
    [void]$sb.AppendLine()
    foreach ($c in $commits) { [void]$sb.AppendLine($c) }
    [void]$sb.AppendLine()
}
$diff = if ($prev) { "https://github.com/$Repo/compare/$prev...$Commit" } else { "https://github.com/$Repo/commits/$Commit" }
[void]$sb.AppendLine("Built from commit $Commit. [All changes]($diff)")

[IO.File]::WriteAllText($Out, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "release notes: $Out ($(if ($prev) { "since $prev" } else { 'first release' }))"
