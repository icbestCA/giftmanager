---
title: Configuration
description: Environment variables, settings.json, and every supported GiftManager setting.
---

GiftManager reads configuration from three sources. For every setting, the first source that
provides a value wins:

1. **Environment variables** — Docker `environment:`, `-e`, or the system environment. These
   always take priority and cannot be changed from the admin panel.
2. **`data/settings.json`** — values saved from the admin panel. Non-secret settings only.
3. **Built-in defaults** — hardcoded in the application.

Secrets are **never** written to `settings.json`. They must be supplied as environment
variables.

:::note[Why a setting may not stick]
A value set in the environment overrides the same value saved in the admin panel. If a setting
"doesn't stick" after saving, check whether an environment variable is overriding it.
:::

## Migrating from a legacy `.env`

Older versions read configuration from `data/.env`. If `data/settings.json` does not exist at
startup, the application performs a one-time migration:

- Secret keys are copied into the process environment for that boot.
- All non-secret keys are written to `data/settings.json`.

Once `settings.json` exists, the legacy `.env` is no longer read. Set secrets as real
environment variables for any future restart.

## Secrets

These values are read from the environment only and are never persisted to `settings.json`.

:::env
SECRET_KEY=                     # Signs session cookies. Must be private and unpredictable. Changing it signs everyone out.
MAILJET_API_KEY=                # Mailjet API key. Required when EMAIL_PROVIDER=mailjet.
MAILJET_API_SECRET=             # Mailjet API secret.
SMTP_PASSWORD=                  # SMTP password. Use this or SMTP_PASSWORD_FILE.
SMTP_PASSWORD_FILE=             # Path to a file containing the SMTP password. A trailing newline is stripped.
OIDC_CLIENT_ID=                 # OIDC client identifier. Enables the OIDC login button when set.
OIDC_CLIENT_SECRET=             # OIDC client secret.
:::

:::note[About "required"]
A variable marked **required** is needed only when the related feature is enabled — Mailjet keys
when `EMAIL_PROVIDER=mailjet`, SMTP credentials when the relay asks for them, or the OIDC values
when OIDC is configured.
:::

:::danger[Always set SECRET_KEY]
The application falls back to an insecure default for `SECRET_KEY` if it is missing. Always set a
strong, private value in production.
:::

## Email

`EMAIL_PROVIDER` selects the delivery backend. There is no automatic fallback between Mailjet
and SMTP.

| Variable             | Description                                                                      | Default    |
| -------------------- | -------------------------------------------------------------------------------- | ---------- |
| `EMAIL_PROVIDER`     | `mailjet` or `smtp`.                                                             | `mailjet`  |
| `SYSTEM_EMAIL`       | Sender ("From") address for all notifications.                                   | *(empty)*  |
| `SMTP_HOST`          | SMTP server hostname. Required for SMTP.                                         | *(empty)*  |
| `SMTP_PORT`          | SMTP port. Set `465` explicitly when using `SMTP_SECURITY=ssl`.                  | `587`      |
| `SMTP_SECURITY`      | `starttls`, `ssl`, or `none`. Certificates and hostnames are always verified.    | `starttls` |
| `SMTP_USERNAME`      | SMTP login. Leave empty together with the password for an unauthenticated relay. | *(empty)*  |
| `SMTP_PASSWORD`      | SMTP password (secret).                                                          | *(empty)*  |
| `SMTP_PASSWORD_FILE` | File containing the SMTP password (secret).                                      | *(empty)*  |

SMTP authentication requires both `SMTP_USERNAME` and a password. Authentication is refused
when `SMTP_SECURITY=none`. Setting both `SMTP_PASSWORD` and `SMTP_PASSWORD_FILE` is an error.

:::note[Legacy keys]
`settings.json` may still contain `SMTP_USE_TLS` and `SMTP_USE_SSL` keys from earlier versions.
TLS is controlled at runtime by `SMTP_SECURITY`; the legacy keys are not used.
:::

## OpenID Connect

| Variable                   | Description                                                                         | Default              |
| -------------------------- | ----------------------------------------------------------------------------------- | -------------------- |
| `OIDC_CLIENT_ID`           | Client ID (secret). Presence enables OIDC.                                          | *(empty)*            |
| `OIDC_CLIENT_SECRET`       | Client secret (secret).                                                             | *(empty)*            |
| `OIDC_SERVER_METADATA_URL` | Provider discovery document, usually ending in `/.well-known/openid-configuration`. | *(empty)*            |
| `OIDC_LOGOUT_URL`          | Provider logout URL.                                                                | *(empty)*            |
| `PRIMARY_OIDC_FIELD`       | First claim to compare, from the provider.                                          | `email`              |
| `SECONDARY_OIDC_FIELD`     | Fallback claim from the provider.                                                   | `preferred_username` |
| `PRIMARY_DB_FIELD`         | First field to compare, in `users.json`.                                            | `email`              |
| `SECONDARY_DB_FIELD`       | Fallback field in `users.json`.                                                     | `username`           |
| `ENABLE_AUTO_REGISTRATION` | Create a profile when no match is found.                                            | `false`              |
| `ENABLE_DEFAULT_LOGIN`     | Show the username/password form. When `false`, only OIDC is offered.                | `true`               |

OIDC configuration is loaded at startup. Changing the client ID, secret, or metadata URL
requires restarting the application. See [OIDC](../administration/oidc.md) for the setup flow.

## Application settings

These can be changed from the admin panel unless the same key is set as an environment
variable.

:::env
LANGUAGE=en                     # Interface language: en or fr.
LOGIN_PAGE_MESSAGE=No account? Contact a family member to create an account!   # Message displayed above the login form.
DELETE_DAYS=30                  # Age, in days, after which a purchased idea is removed by the deletion routine.
ENABLE_SELF_REGISTRATION=false  # Allow users to create accounts from the login page.
JOINING_CODE=""                 # Code required for self-registration. Empty means no code is asked.
ENABLE_LINK_SHARING=true        # Allow public share links.
REORDERING=true                 # Show the drag-and-drop reordering control on the My Ideas page.
IMGENABLED=false                # Allow images on gift ideas.
CURRENCY_SYMBOL=$               # Symbol used for gift values (up to 5 characters in the UI).
CURRENCY_POSITION=before        # before or after the amount.
HIDE_PURCHASER=user_choice      # global, disabled, or user_choice. Controls whether buyer names are hidden.
:::

### Notification templates

The two email bodies and subjects can also be set from the admin panel. See
[Email](../administration/email.md) for their placeholders.

| Variable                     | Default                                                                                               |
| ---------------------------- | ----------------------------------------------------------------------------------------------------- |
| `DELETED_IDEA_EMAIL_SUBJECT` | `IDEAS DELETED`                                                                                       |
| `DELETED_IDEA_EMAIL_BODY`    | `This idea, '{idea_name}', has been deleted but you already BOUGHT IT.`                               |
| `SECRET_SANTA_EMAIL_SUBJECT` | `Your Secret Santa assignment is ready!`                                                              |
| `SECRET_SANTA_EMAIL_BODY`    | See [Email](../administration/email.md). Supports `{pool_name}`, `{recipient_name}`, `{giftee_name}`. |

Settings saved from the admin panel are written to `data/settings.json` and take effect
immediately. Only OIDC credentials and the SMTP/email backend configuration need a restart.

## Settings file

`data/settings.json` is created automatically on first start. Missing keys are backfilled with
their defaults when a newer version starts, so the file can safely be kept across upgrades.

```json title="data/settings.json"
{
  "SYSTEM_EMAIL": "",
  "DELETE_DAYS": "30",
  "LANGUAGE": "en",
  "CURRENCY_SYMBOL": "$",
  "CURRENCY_POSITION": "before",
  "HIDE_PURCHASER": "user_choice"
}
```

The example above is abbreviated. The application writes the full set of non-secret keys.

## Related pages

::linkbutton[Installation]{href="installation.md"}

::linkbutton[Email]{href="../administration/email.md" variant="secondary"}

::linkbutton[OIDC]{href="../administration/oidc.md" variant="secondary"}

::linkbutton[Advanced settings]{href="../administration/advanced.md" variant="secondary"}
