# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Report security vulnerabilities privately via GitHub Private Vulnerability Reporting:
- https://github.com/mnevie/connector-kit/security/advisories/new

## Triage SLA

Mnevie Core Engineering acknowledges and triages security reports within **2 business days**.

## Supported Versions

Security fixes are released for the latest `main` branch and current `0.x` releases.

## Zero-PII Reporting Rule

Never include personal or sensitive data in vulnerability reports, crash dumps, or diagnostics attachments:
- No OAuth tokens, refresh tokens, Personal Connector Tokens, or encryption keys
- No local SQLite database files or OS keychain exports
- No message bodies, contact names, phone numbers, or email addresses

## Architectural Security Posture

`mnevie/connector-kit` operates under an untrusted-client model against the Mnevie Universal Ingestion API (`https://ingest.mnevie.com/v1`):
- Authentication uses OAuth 2.1 + PKCE (`S256`) with OS secret storage (`safeStorage`) or scoped installation tokens.
- Server-issued policy, generation fencing, and tenant isolation are enforced authoritatively by Mnevie servers.
- Zero internal cluster credentials, database connections, or LLM API keys exist in this repository.
