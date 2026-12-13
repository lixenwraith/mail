This is a contract, not a suggestion.

This file holds what agents need to know of mail alone. The rules every
lixenwraith repository shares are in [AGENTS-COMMON.md](AGENTS-COMMON.md), and
they bind every repository in the task: read them before this file. Line 1 of each
copy is its version; `head -n1 ../*/AGENTS-COMMON.md` lists the copies in the
task's checkouts, and where another lixenwraith repository's copy is higher than
this one's, read that copy first. Where this file and AGENTS-COMMON.md disagree,
this file holds for mail.

# mail

A small SMTP client for Go, built on the standard library alone: plain or HTML
email with attachments through a relay, with TLS on by default, retries of what
can pass, and connections kept for reuse.
