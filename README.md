# Muzzamil Two-Step Login Security

Protect WordPress accounts with two-step login security — scan a QR code with any TOTP authenticator app, or set up automatically with Google, Microsoft, or Facebook in one click.

## Features

- **Manual setup (TOTP):** RFC 6238 authenticator-app enrollment via `otpauth://` URI and a locally generated QR code (no external services)
- **Automatic setup (OAuth 2.0):** one-click sign-in verification with Google, Microsoft, or Facebook — PKCE, single-use state, and browser-bound cookies
- **Encrypted storage:** TOTP secrets and OAuth client secrets encrypted with AES-256-GCM, keyed to the site's WordPress auth salt
- **Recovery codes:** 10 one-time codes stored as keyed HMAC-SHA256 hashes
- **Brute-force protection:** per-user/per-IP rate limiting and TOTP replay prevention
- **Standard login pipeline:** social sign-in authenticates through `wp_signon()` so all core and third-party auth hooks remain active

## Installation

1. Upload the `muzzamil-two-step-login-security` folder to `/wp-content/plugins/`, or install from the WordPress Plugin Directory.
2. Activate **Muzzamil Two-Step Login Security** — you will be redirected to the setup page.
3. Choose **Automatic Setup** (configure provider apps once under *Social Login*) or **Manual Setup** (scan the QR code with any TOTP app).

## Requirements

- WordPress 6.0+
- PHP 7.4+ with OpenSSL AES-256-GCM support

## License

GPL-2.0-or-later. See [LICENSE.txt](LICENSE.txt).

Bundled `assets/qrcode-generator.js` (Kazuhiko Arase, MIT) — see [third-party-notices.txt](third-party-notices.txt).
