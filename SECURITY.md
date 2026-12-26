# Security Policy

## Supported development line

Security fixes are developed against the default branch. The current version is a release candidate and has not been designated as a supported production release.

## Reporting a vulnerability

Do not publish an exploitable vulnerability, private key, seed, token or sensitive audit record in a public issue.

Use GitHub's **Report a vulnerability** action in the repository Security tab to submit a private report. Include the affected commit or version, a concise impact description and a reproducible proof of concept that does not expose real credentials or third-party data.

A public disclosure should be coordinated after a fix or mitigation is available. No response-time or remediation-time guarantee is made by this policy.

## In-scope examples

- signature acceptance after payload, key, context or envelope substitution;
- KEM or authenticated-encryption failures that expose plaintext or bypass authentication;
- parser ambiguity, unsafe resource consumption or malformed-input handling that affects security;
- private-key or shared-secret disclosure caused by this code;
- dependency or workflow weaknesses that are exploitable in this repository.

## Security claims

No claim is made that SIRM-Security is impossible to break, has undergone independent cryptographic review, is formally verified end-to-end, is FIPS 140-3 validated or is approved for production deployment.

Secure key custody, host hardening, TLS deployment, authorization policy and protection against compromise of the endpoint holding a private key are outside this library's guarantees.
