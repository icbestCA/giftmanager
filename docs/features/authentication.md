---
title: Signing in
description: Password login, guest login, self-registration, and OpenID Connect in GiftManager.
---

GiftManager supports four ways to reach the application: local password login, guest password
login, self-registration, and OpenID Connect (OIDC). The login page adapts to whichever options
are enabled.

## Ways to sign in

| Method            | Credential            | Available when                                    |
| ----------------- | --------------------- | ------------------------------------------------- |
| Password login    | Username and password | `ENABLE_DEFAULT_LOGIN` is `true` (the default).   |
| Guest login       | Password only         | At least one guest account exists.                |
| Self-registration | New account form      | `ENABLE_SELF_REGISTRATION` is `true`.             |
| OIDC              | Provider account      | `OIDC_CLIENT_ID` and the provider are configured. |

## Password login

The login form asks for a **username** and **password**.

- Usernames are matched case-insensitively.
- Passwords are stored as **Argon2id** hashes and verified against the stored hash. Plain-text
  passwords are never stored.
- The message at the top of the form comes from `LOGIN_PAGE_MESSAGE` and can be edited under
  [Login settings](../administration/login-settings.md).
- Invalid credentials produce a specific error: **User does not exist** or **Wrong password**.

Sessions are signed cookies. Changing `SECRET_KEY` invalidates all existing sessions but does
not change accounts or data.

:::note[Shared lists cannot sign in]
Pseudo-users used for shared lists (`shared_*`) are hidden from login even if someone knows the
username. Attempting to sign in with one returns **User does not exist**.
:::

## Self-registration

Self-registration must be enabled under
[Advanced settings](../administration/advanced.md). When enabled, the login page shows a
**Create New Account** button.

A new account requires:

- username (stored lowercase; must be unique)
- full name
- password and confirmation
- email (optional, must be unique when provided)
- birthday (optional)
- avatar (defaults to the built-in avatar)

If a **joining code** is configured, the user must enter it to register. Leave `JOINING_CODE`
empty to allow open registration.

Self-registered accounts are created as non-admin, non-guest users with no family groups. An
administrator can assign groups afterwards. There are no password-complexity rules.

## Guest login

Guest accounts sign in with a **password only** — no username. The login page shows the
**I have a guest password** button whenever at least one guest account exists.

:::caution[Guest passwords must be unique]
The application finds the guest by verifying the submitted password against every guest account.
Two guests with the same password would be ambiguous, so choose a unique one for each. See
[Guest accounts](guest-accounts.md) for how to create and limit them.
:::

## OIDC login

When OIDC is configured, **Login with OIDC** starts the authorization-code flow. The user is
redirected to the provider, then back to `/auth`, where claims are compared against
`users.json`.

If no account matches and `ENABLE_AUTO_REGISTRATION` is enabled, a profile is created and the
user is sent to `/setup_profile` to fill in missing information. Otherwise login is refused
with a message that auto-registration is disabled. See [OIDC](../administration/oidc.md).

## Profile, password, and email

From the dashboard **Menu**, a signed-in user can:

- change their **avatar** (upload an image or generate a random SVG avatar);
- change their **password** (requires the current password and a matching confirmation);
- change their **email** address;
- toggle **Group users on dashboard**, which groups people by family on the dashboard;
- open **Shared Lists**, **Public links**, the **theme** switch, and, for administrators,
  **Admin Dashboard**.

## Logging out

**Logout** clears the session and expires the session cookie. The user is returned to the login
page.

## Related pages

::linkbutton[Guest accounts]{href="guest-accounts.md"}

::linkbutton[OIDC]{href="../administration/oidc.md" variant="secondary"}

::linkbutton[Login settings]{href="../administration/login-settings.md" variant="secondary"}
