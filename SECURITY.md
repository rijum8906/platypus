# Security Policy

This file explains how to report a vulnerability. For how the system protects
accounts, tokens, MFA, and requests, see
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

## Supported versions

Platypus is pre-1.0. Only the latest commit on `main` gets security fixes.
Fixes are listed in [CHANGELOG.md](CHANGELOG.md).

## Report a vulnerability

Do not open a public issue for a security problem.

Use one of these private channels:

1. GitHub private vulnerability reporting: go to
   <https://github.com/rijum8906/platypus/security/advisories/new>.
2. Email <rijum8906@gmail.com> with the subject `Security: platypus`.

If you are not sure a problem is a vulnerability, report it in private first.

## What to include

- A short summary of the problem.
- Steps to reproduce it, or a proof-of-concept request.
- The affected commit, branch, or version.
- The impact you expect: what an attacker can do, and what they need to start.
- A suggested fix, if you have one.

## What happens next

The maintainer will:

1. Acknowledge your report and ask for missing details.
2. Confirm the problem and rate its impact.
3. Prepare a fix and tell you when it is planned.
4. Credit you in the changelog or advisory, unless you ask not to.

Please give the maintainer time to release a fix before you publish details.

## In scope

Examples of problems we want to hear about:

- Authentication or authorization bypass.
- Flaws in token signing, verification, expiry, or revocation.
- Session handling flaws, such as another user's session being listed or revoked.
- Password hashing or credential storage problems.
- SQL injection, or any query that trusts client input unsafely.
- Leaks of secrets or internal details in responses or logs.

## Out of scope

- The default secrets in `compose.yaml`. They are for local development only,
  and the deployment guide says to replace them. Report them only if you show a
  real impact in a deployed setup.
- Missing features, such as rate limiting or a refresh endpoint. These are
  known gaps, not vulnerabilities. Open a normal issue instead.
- Reports that need physical access to a machine or database.
- Spam, automated scanner output without proof of impact, and social engineering.

## Safe harbor

We will not pursue legal action against researchers who:

- Act in good faith and follow this policy.
- Test only on their own accounts and data.
- Do not harm, degrade, or overload the service.
- Do not access or keep other people's data.
- Give a reasonable time to fix the problem before public disclosure.

Thank you for helping keep Platypus and its users safe.
