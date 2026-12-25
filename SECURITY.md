# Security policy

## Supported version

Only the latest version (1.5.1) is supported.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Security → Report a vulnerability** on this repository's GitHub page. Include the steps to reproduce it and what an attacker could do.

## Known limits

- **Same-user access:** the app protects against other users on the machine, not against malware already running as you. Such a process could delete `auth.json` or read the database.
- **Sign-in is off by default.** Turn it on from the Security Panel in the app.
- **Secrets on disk:** the TOTP secret and the optional Google client secret are stored unencrypted in `auth.json`, readable only by your user.
- **Audit log:** the hash chain reveals edits to existing rows. Someone who can write to the database could still rebuild the whole chain.
- **Root actions:** killing other users' processes and the deep hardware scan ask for your password through `pkexec`. When run from a source checkout, the scan script is a file your user can edit, so prefer an installed package.
- **Test hook:** `SENTINEL_TEST_OIDC_BASE` redirects Google sign-in to a local mock server. Never set it outside the tests.

## Never commit

The release signing key (`build/gpg/`), `auth.json`, `sentinel.db`, hardware caches and exported reports. They are covered by [.gitignore](.gitignore).
