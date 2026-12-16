---
title: Admin dashboard
description: The admin navigation, permission model, and when a restart is required.
---

The admin dashboard is available at `/admin` and is restricted to accounts with the `admin`
flag. It is the entry point for all administrative configuration.

:::note[Administrators only]
`admin_required` checks that the session user exists and has `admin: true`. Everyone else is
redirected to the dashboard with an error.
:::

## Navigation

The sidebar is organized into two groups.

**Management**

| Page                                         | Purpose                                                        |
| -------------------------------------------- | -------------------------------------------------------------- |
| [Users](../features/users.md)                | Edit, promote, or delete regular accounts.                     |
| [Secret Santa](../features/secret-santa.md)  | Create and manage gift exchanges.                              |
| Add User                                     | Create an account directly, including its avatar and password. |
| [Families](../features/families.md)          | Group accounts to control visibility.                          |
| [Guest Users](../features/guest-accounts.md) | Create password-only guest accounts.                           |

**Configuration & Maintenance**

| Page                                | Purpose                                                       |
| ----------------------------------- | ------------------------------------------------------------- |
| [Deletion Script](deletion.md)      | Set the retention period and run cleanup now.                 |
| [Email Settings](email.md)          | Sender address, notification templates, and test delivery.    |
| [Login Settings](login-settings.md) | The message shown on the login page.                          |
| [OIDC Settings](oidc.md)            | Connect an OpenID Connect provider.                           |
| [Advanced](advanced.md)             | Privacy, currency, images, reordering, sharing, and language. |

A **To Dashboard** link returns to the user-facing side of the application.

## Permission model

- `admin_required` checks that the session user exists and has `admin: true`. Otherwise the
  request is redirected to the dashboard with an error.
- `login_required` checks for a valid session. Guest accounts are additionally blocked from
  routes that are not explicitly guest-compatible.
- Because shared lists are stored as pseudo-users, they are never valid administrators and are
  excluded from the Users page.

## When a restart is required

Most settings are read on each request and take effect immediately after saving, including:

- login message, currency, reordering, images, public links, self-registration, privacy, and
  language;
- email sender address and notification templates.

:::caution[Restart after these changes]
A restart is required when changing:

- OIDC client ID, client secret, or server metadata URL (registered at startup);
- the email backend environment variables (`EMAIL_PROVIDER`, SMTP host/port/security/username,
  Mailjet keys), which are read from the environment when the container or process starts.
:::

## Related pages

::linkbutton[Configuration]{href="../getting-started/configuration.md"}

::linkbutton[First-time setup]{href="../getting-started/setup.md" variant="secondary"}
