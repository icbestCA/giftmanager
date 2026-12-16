---
title: Login settings
description: Edit the message shown above the GiftManager login form.
---

**Admin Dashboard → Login Settings** (`/edit_login_message`) edits the message shown above the
login form.

- The message is stored as `LOGIN_PAGE_MESSAGE` in `settings.json`.
- It is displayed inside the information box at the top of the login page.
- Changes apply immediately; no restart is required.
- If `LOGIN_PAGE_MESSAGE` is set as an environment variable, that value overrides the one saved
  in the admin panel.
- Empty messages are rejected.

The default message is:

:::note[Default login message]
No account? Contact a family member to create an account!
:::

:::tip[Useful for onboarding]
Point new members at the person who can create their account, or mention the joining code when
self-registration is enabled.
:::

For the related account options, see [Signing in](../features/authentication.md).

## Related pages

::linkbutton[Signing in]{href="../features/authentication.md"}

::linkbutton[Advanced settings]{href="advanced.md" variant="secondary"}

::linkbutton[Configuration]{href="../getting-started/configuration.md" variant="secondary"}
