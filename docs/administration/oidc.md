---
title: OIDC
description: Connect GiftManager to an OpenID Connect provider such as Keycloak, Authelia, or Authentik.
---

GiftManager can authenticate users through any OpenID Connect provider, including Keycloak,
Authelia, and Authentik. Instead of storing an application password, users sign in with the
provider and are matched to an account in `users.json`.

:::danger[Restart after changing credentials]
OIDC registration happens at startup. **Restart the application after changing the client ID,
client secret, or server metadata URL.**
:::

## Configuration

The OIDC client credentials are environment variables and are never saved to `settings.json`:

| Variable                   | Description                                                                           |
| -------------------------- | ------------------------------------------------------------------------------------- |
| `OIDC_CLIENT_ID`           | Client ID. Setting it enables the OIDC button.                                        |
| `OIDC_CLIENT_SECRET`       | Client secret.                                                                        |
| `OIDC_SERVER_METADATA_URL` | Provider discovery document, typically ending in `/.well-known/openid-configuration`. |
| `OIDC_LOGOUT_URL`          | Provider logout URL, stored with the settings.                                        |

The remaining values are read from `settings.json` and can be edited on the
**Admin Dashboard → OIDC Settings** page:

| Variable                   | Default              |
| -------------------------- | -------------------- |
| `PRIMARY_OIDC_FIELD`       | `email`              |
| `SECONDARY_OIDC_FIELD`     | `preferred_username` |
| `PRIMARY_DB_FIELD`         | `email`              |
| `SECONDARY_DB_FIELD`       | `username`           |
| `ENABLE_AUTO_REGISTRATION` | `false`              |
| `ENABLE_DEFAULT_LOGIN`     | `true`               |

The provider registration must allow the callback URL `/auth` on your external address. The
application derives the scheme from `X-Forwarded-Proto`, so it works correctly behind a reverse
proxy.

The requested scopes are `openid profile email phone`.

## Login flow

:::steps
1. The **Login with OIDC** button sends the user to `/login_oidc`.
2. A nonce and state are generated and stored in the session.
3. The user authorizes at the provider.
4. The provider returns to `/auth`.
5. The state is checked to prevent CSRF, the token is exchanged, and the ID token is parsed.
6. Claims are compared with `users.json` using the configured field mapping.
:::

### Field matching

The application compares the **primary** OIDC claim with the primary database field. If there is
no match, it compares the **secondary** claim with the secondary database field. Matching is
case-insensitive.

:::details[Common claims and database fields]
Common provider claims:

- `given_name` / `name` — display name
- `email` — email address
- `preferred_username` — login name

Matching database fields in `users.json`:

- `full_name`
- `email`
- `username`
:::

At least one field pair must match. The default mapping (`email` → `email`, then
`preferred_username` → `username`) is recommended because it is widely supported.

### Auto-registration

If no account matches and `ENABLE_AUTO_REGISTRATION` is enabled, GiftManager creates a profile
from the provider's `preferred_username`, `email`, and `name`, then redirects the user to
`/setup_profile`. There they can set a birthday, choose an avatar, and — if password login is
enabled — set a password.

When auto-registration is disabled, unmatched users receive an error and are returned to the
login page.

### Disabling password login

Set `ENABLE_DEFAULT_LOGIN=false` to replace the username/password form with an OIDC-only page.
Guest password login remains available if guest accounts exist.

## Setup page

**Admin Dashboard → OIDC Settings** (`/setup_oidc`) edits the non-secret OIDC settings and
validates required fields. Credentials entered there are applied to the running process for
convenience, but they are not persisted.

:::caution[Credentials must be environment variables]
Set `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` as environment variables so they survive restarts.
Values entered on the setup page are applied to the running process only.
:::

## Notes

- The **Logout** action clears the local application session. It does not call the provider's
  logout endpoint.
- Changing `ENABLE_DEFAULT_LOGIN` takes effect on the next login page request.
- OIDC users are ordinary accounts once matched; they can still be administrators, belong to
  families, and use every other feature.

## Related pages

::linkbutton[Signing in]{href="../features/authentication.md"}

::linkbutton[Configuration]{href="../getting-started/configuration.md" variant="secondary"}
