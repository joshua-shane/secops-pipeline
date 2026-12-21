# Security Policy

## secops-pipeline
Reusable CI security policy gate.

## Reporting a vulnerability
Report security issues privately rather than via a public issue:

- Open a private security advisory at https://github.com/joshua-shane/secops-pipeline/security/advisories/new, or
- Contact me via https://github.com/joshua-shane.

I aim to acknowledge reports within 7 days and coordinate disclosure before any public advisory.

## Supported versions
Latest release / `main` is supported; older versions are best-effort.

## Scope
In scope: vulnerabilities in secops-pipeline itself (e.g. the tool leaking content it scans, or producing incorrect/unsafe output).
Out of scope: findings that secops-pipeline is designed to detect in a user's code or configuration - those are results, not tool vulnerabilities.