# Changelog

All notable changes to Veyra are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/).

## [1.3.1] - 2026-12-22

### Security
- Rebuild the runtime image with patched Alpine packages for CVE-2026-124747. CI refreshes the runtime stage on every build so cached package upgrades cannot hide available security fixes.

## [1.3.0] - 2026-12-17

### Upgrade notes

- Read the [security upgrade and recovery guide](docs/SECURITY-UPGRADE.md) before starting the new image. Verify a consistent backup and preserve the original secrets. Back up S3 separately.
- The first upgrade signs all users out once. Administrators must enroll TOTP before accessing the dashboard.
- New and edited public links must expire. Previously permanent links receive a one-time access window (30 days by default) without deleting their files at that deadline. Existing finite expiries remain unchanged.

### Added

- WebAuthn passkeys for passwordless sign-in with any enabled second factor still required, plus new-browser email alerts when SMTP is configured.
- Configurable session and link lifetimes, encrypted offline local backups with test restores, weekly CI and release-version checks.

### Security

- Require fresh authentication to replace TOTP, keep the current factor active until confirmation and revoke other sessions after replacement.
- Revoke prior share grants on password or link rotation and require counted transfers for download-limited shares instead of inline previews.
- Enforce Secure cookies and HSTS on HTTPS, reduce sensitive logging and refresh runtime and build dependencies.

## [1.2.3] - 2026-10-01

### Fixed

- Make the Security navigation link reach the home page section from other
  pages and scroll to it after the home page renders
- Update Fastify to 5.12.5 to address the HTTP/2 trailer denial-of-service advisory

## [1.2.4] - 2026-10-06

### Fixed

- Replace the browser-native share deletion prompt with an accessible confirmation
  dialog styled to match the selected Veyra theme

### Security

- Refresh vulnerable transitive dependencies, including multipart handling,
  source-map parsing, and deep-copy utilities

## [1.2.2] - 2026-09-30

### Security

- Upgrade Nodemailer to 10.0.13, which includes fixes for the reported
  Dependabot advisories and subsequent security-related parser issues
- Refresh vulnerable transitive `fast-uri` and `brace-expansion` dependencies

## [1.2.1] - 2026-09-29

### Added

- Added a signed-in Profile page for updating account email and password, with
  direct access to personal security and preference settings
- Added one-time email confirmation for account address changes

### Security

- Require the current password and, when enabled, a TOTP or recovery code for
  account credential changes
- Revoke active sessions after password or email changes and invalidate pending
  email changes when a password is reset or changed

## [1.2.0] - 2026-09-11

### Added

- Added active-session management in Settings, including remote sign-out for
  sessions on other devices

### Security

- Applied non-breaking dependency security updates
- Refreshed Alpine runtime security packages in the Docker image

## [1.1.5] - 2026-08-08

### Changed

- Unified the typography and numeric alignment in the account and instance
  storage summaries
- Replaced browser-native capacity bars with rounded, theme-aware progress
  indicators and improved summary spacing

## [1.1.4] - 2026-08-08

### Changed

- Modernized the storage backend selector with theme-aware styling and a
  consistent dropdown indicator
- Replaced the browser-native branding logo picker with an accessible,
  theme-aware upload control and visible upload state
- Refined the branding accent picker and settings field focus feedback

## [1.1.3] - 2026-08-08

### Changed

- Restyled the reverse-upload request instructions and expiry controls to use
  the same rounded, theme-aware appearance as the rest of the form
- Added clearer hover, focus, placeholder, and resizing behavior to the
  request instructions field

## [1.1.2] - 2026-08-07

### Fixed

- Health and public configuration endpoints now derive the application version
  from package metadata instead of a stale hardcoded value
- The web fallback configuration uses the same package version, preventing
  release metadata from drifting across the server and client

## [1.1.1] - 2026-08-07

### Security

- Security-related request failures now include the HTTP method, query-free
  path, client IP, and response status in structured server logs
- Query strings are excluded from failure logs to prevent accidental exposure
  of tokens or other sensitive URL parameters
- Updated `brace-expansion` and `fast-uri` transitive dependencies to address
  high-severity denial-of-service and URL host-confusion advisories

## [1.1.0] - 2026-07-25

### Added

- Cryptographically secure share-password generator with one-click copy
- Explicit, disabled-by-default option to include a share password in the
  initial recipient email
- Success-screen password copy while the value remains available in the
  current browser tab

### Security

- Share passwords remain hash-only at rest; an email password is submitted
  only during finalization, verified against the stored `scrypt` hash, and
  never retained in recoverable form
- Manual email retries remain link-only, and password-bearing email content is
  HTML-escaped and excluded from subjects, URLs, responses, storage, and audit
  events

## [1.0.0] - 2026-07-25

### Added

- Resumable file and folder uploads with offset validation, progress, speed,
  ETA, pause, and resume
- Atomic per-user and instance quota reservations with a local free-space guard
- QR codes, safe inline previews, direct links, Range requests, and streamed
  download-all ZIP archives
- Reverse upload requests and owner-only submission inboxes
- Controlled branding and safe raster logo re-encoding
- Expiring invitation onboarding and aggregate-only global administration
- Fail-closed ClamAV scanning and quarantine
- OIDC Authorization Code + PKCE with explicit account linking
- Local and S3-compatible object storage
- Durable object-deletion retries and safe S3-to-local backend switching
- Crash reconciliation for resumable offsets and idempotent completion effects
- Sequential lazy streaming for large download-all archives
- Multi-user authentication, TOTP, recovery codes, email verification, password
  recovery, SMTP delivery, and account suspension
- Six responsive themes

### Security

- High-entropy hash-only public capabilities
- AES-256-GCM protection for recoverable links and integration secrets
- Path normalization, opaque object keys, ZIP traversal prevention, CSP,
  rate limits, and privacy-preserving audit events

[1.3.0]: https://github.com/Liionboy/veyra/releases/tag/v1.3.0
[1.2.1]: https://github.com/Liionboy/veyra/releases/tag/v1.2.1
[1.2.2]: https://github.com/Liionboy/veyra/releases/tag/v1.2.2
[1.2.3]: https://github.com/Liionboy/veyra/releases/tag/v1.2.3
[1.2.4]: https://github.com/Liionboy/veyra/releases/tag/v1.2.4
[1.1.5]: https://github.com/Liionboy/veyra/releases/tag/v1.1.5
[1.2.0]: https://github.com/Liionboy/veyra/releases/tag/v1.2.0
[1.1.4]: https://github.com/Liionboy/veyra/releases/tag/v1.1.4
[1.1.3]: https://github.com/Liionboy/veyra/releases/tag/v1.1.3
[1.1.2]: https://github.com/Liionboy/veyra/releases/tag/v1.1.2
[1.1.1]: https://github.com/Liionboy/veyra/releases/tag/v1.1.1
[1.1.0]: https://github.com/Liionboy/veyra/releases/tag/v1.1.0
[1.0.0]: https://github.com/Liionboy/veyra/releases/tag/v1.0.0
