# Security

adkos is an experiment, mostly written by LLMs, and it has never had an
external security audit. Do not use it to protect anything that matters.
Security reports are still very welcome: finding where the design or the
code falls short is part of the point of the project.

## Reporting a vulnerability

Report it privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Please do not open a public
issue for something that could be exploited.

Useful details are the commit you tested, how to reproduce it (a shell
command, a boot scenario or a test case) and what an attacker gains.

## What to expect

This is a personal project, so there is no fixed response time. Reports are
read and answered in the private advisory. An exploitable issue stays private
until its fix is merged; then the advisory is published, with credit unless
you prefer otherwise.

## Scope

Only the latest `main` is supported. Everything in the repository is in scope:
the loader, the kernel, the user-space drivers and services, and the build
tooling in `xtask`.
