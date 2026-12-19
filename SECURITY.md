# Security policy

vibecheck-scan reads code that may not be trustworthy, so a security problem in the tool itself matters. Thank you for helping keep it safe.

## Reporting a problem

Please **don't open a public issue** for a security problem. Use GitHub's private reporting instead: on the repository page, go to **Security → Report a vulnerability**.

Include what you found, how to reproduce it, and what an attacker could do with it. You'll get a reply within a week. Once a fix is released you'll be credited, unless you'd rather not be.

## What counts

- Anything that makes the scanner run code, open network connections, or read files outside the folder it was given.
- Input that makes the scanner hang or use unbounded memory.
- Secrets appearing unmasked in any output.
- Problems in the release process or the GitHub Action.

A rule missing a mistake, or flagging safe code, is not a security problem: please open a normal issue for those.

## Supported versions

Security fixes go into the latest release.
