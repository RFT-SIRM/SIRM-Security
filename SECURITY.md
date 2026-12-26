# Security Policy

## Supported development line

Security fixes are developed against the default branch. No numbered release has been designated as a supported production release yet.

## Reporting a vulnerability

Do not publish an exploitable vulnerability, private key, token, or sensitive audit record in a public issue.

Use GitHub's **Report a vulnerability** action in the repository Security tab to submit a private report. Include the affected commit or release, a concise impact description, and a reproducible proof of concept that does not expose real credentials or third-party data.

A public disclosure should be coordinated after a fix or mitigation is available. No response-time or remediation-time guarantee is made by this policy.

## Security scope

Reports are in scope when they demonstrate a reproducible security impact in SIRM-Security, including:

- signature acceptance after payload, key, context, or envelope substitution;
- KEM or authenticated-encryption failures that expose plaintext or bypass authentication;
- parser ambiguity, unsafe resource consumption, or malformed-input handling that affects security;
- private-key or shared-secret disclosure caused by this code;
- dependency or workflow weaknesses that are exploitable in this repository.

The following are not security guarantees provided by this project: secure key custody, host hardening, TLS deployment, authorization policy for a running service, or protection against compromise of the endpoint holding a private key.
