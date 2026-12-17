# Security upgrade and recovery

This guide covers upgrades from 1.2.x to Veyra 1.3.0 (`adrianbrisca/veyra:1.3.0`). Test on a separate instance first and pin the verified image digest. Restrict initial setup to the operator. Do not run first-install key generation on an existing instance.

## Before starting the updated server

1. Confirm access to the administrator's local password, enrolled authenticator or unused recovery codes. Do not rely on a logged-in browser. Set up working SMTP. Restrict the origin port and terminate TLS at a trusted proxy. Exclude capability URLs and OIDC parameters from proxy, CDN and monitoring logs.
2. Stop writes and take a consistent snapshot of **all** local data. Run the backup checks below. Back up S3 separately. Keep the original application version, instance secret, IP salt and matching snapshot for rollback. Never regenerate the instance secret during an upgrade.
3. Configure `VEYRA_BASE_URL` to match the browser's external origin, including the port. HTTPS forces Secure cookies and HSTS even when the flag is false. Use `VEYRA_SECURE_COOKIES=true` in production and `VEYRA_TRUST_PROXY=true` only when the trusted proxy is the sole path to the origin. Plain HTTP is intended for local development. Keep the WebAuthn hostname stable.
4. `VEYRA_SESSION_HOURS` sets absolute session lifetime (1–720 hours, default 168). A shorter policy also shortens current sessions at startup. `VEYRA_MAX_LINK_HOURS` limits new and edited file links and new upload requests (1–8760 hours, default 720). Default expiry is the smaller of one week and this limit. No new permanent links. Existing finite expiries remain unchanged. Previously permanent links receive one grace period from upgrade, capped by the configured limit. Restarts do not renew it. This access deadline alone does not delete old objects. Normal explicit share expirations still trigger deletion.
5. On first startup, migration 3 invalidates previous sessions once. The admin has only enrollment, status and logout access until TOTP is enabled. Save the recovery codes offline. Roll back by restoring the matching offline snapshot in an isolated volume before starting the previous image. Do not point an older image at the upgraded database.

## Account and sharing controls

- Replace an authenticator in Settings with your password and existing code or recovery code. A pending secret is session-bound for ten minutes. Cancel or abandon setup without disabling the old factor. Confirmation atomically replaces the factor and recovery codes and revokes other sessions. Admin MFA cannot be disabled.
- In Settings, register a discoverable passkey with a password and, if enabled, a second factor. User verification is required. Up to 12 credentials per account. A passkey replaces the login password; TOTP or a one-use recovery code is still required when enabled, including for OIDC sign-in. Removing a passkey signs out other sessions. Review registered passkeys after account recovery.
- A signed, HttpOnly cookie recognizes a browser for up to 90 days after SMTP notification. It is not an authentication credential. New profiles, cleared cookies and password changes may trigger another alert. Audit events record unknown browsers even without SMTP. Email failure is logged and does not block sign-in. This is not hardware identification.
- Password rotation and link regeneration invalidate previous access grants for subsequent requests, not content already delivered. Download-limited shares do not expose original bytes via inline previews. A counted file or ZIP transfer is not copy protection.

## Encrypted local backups (Linux host, Python 3.11+, GnuPG 2.4)

Use a private working filesystem with enough space for the encrypted archive, a temporary decrypted tar and a test restore. Use an offline copy or read-only coordinated snapshot, not an active Docker volume. The script does not pause services. Keep the backup key outside the snapshot, distinct from `VEYRA_SECRET`. Store the secret files and backup key separately in protected escrow.

```bash
# Example paths only. Create the key once in a protected directory; never replace it.
(umask 077; set -C; openssl rand -hex 32 > /secure/veyra-backup.key)
python3 scripts/backup.py create /private/veyra-001.gpg --offline-snapshot /snapshots/veyra-data --key-file /secure/veyra-backup.key
python3 scripts/backup.py verify /private/veyra-001.gpg --key-file /secure/veyra-backup.key
python3 scripts/backup.py restore /private/veyra-001.gpg --destination /private/new-restore --key-file /secure/veyra-backup.key
```

Creation streams regular files into GnuPG AES-256 symmetric encryption with integrity protection and publishes the archive only after a test restore. Links and special files are refused. Verification checks encrypted integrity before unpacking, SQLite integrity and foreign keys, plus size and SHA-256 of local and quarantined objects referenced by the file tables. S3 objects are counted, **not backed up or verified**. Back up versioned objects with their matching metadata and test provider access separately. On restore set ownership to the runtime user, keep the restored instance offline and test decryption with the original instance secret before cutover. Invalidate restored sessions and review old links before exposing any restored system.

## Maintainers

After aligning root and workspace versions, run `npm run sync:versions`. CI and release checks reject version drift. CI also runs Tuesdays at 04:17 UTC. Run `npm ci`, `npm run check`, `npm audit`, `python3 scripts/test_backup.py`, and optionally `python3 scripts/test_passkeys.py` (Python Playwright + Chromium; synthetic account and virtual authenticator). Scan the final release candidate. Keep the scoped `readdir-glob` override until its supported minimatch range includes the security fixes. Exercise ZIP creation when changing that override.
