# Security Policy

Tarnish reads untrusted binaries by design, so bugs in how it parses them
matter. Crashes, memory corruption or code execution triggered by a crafted
executable, PDB or processor spec (in the Rust loaders or the C++ engine) are
security issues.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub:
the repository's **Security** tab → **Report a vulnerability**.

Include:

- the Tarnish commit you tested
- steps to reproduce, and the file that triggers it if you can share it
- what happens (crash, hang, memory error, and so on)

We'll acknowledge the report, keep you posted while we fix it, and credit you
when the fix ships unless you'd rather we didn't.

## Supported versions

Fixes go into `main`. There are no separate release branches yet.

## Analyzing malware

Tarnish decompiles; it never runs the binaries it opens. Still, treat
samples you don't trust with the usual care: keep them in a VM or isolated
folder, and don't double-click them.
