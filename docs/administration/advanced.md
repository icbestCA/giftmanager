---
title: Advanced settings
description: Privacy, currency, images, reordering, self-registration, public links, and language.
---

**Admin Dashboard → Advanced** (`/setup_advanced`) groups the remaining application options.
Each section is saved independently. Values saved here go to `settings.json` and take effect
immediately, unless the same key is also set as an environment variable.

## Hide purchaser identity

Controls whether the name of the person who bought a gift is visible to others.

| Value                   | Behaviour                                            |
| ----------------------- | ---------------------------------------------------- |
| `global`                | Every purchase is shown as anonymous to other users. |
| `disabled`              | Buyer names are always visible.                      |
| `user_choice` (default) | The buyer decides whether to purchase anonymously.   |

This affects how `bought_by` is displayed on another person's list. You always see your own
purchases correctly, and the buyer is never exposed to the list owner.

## Reordering button

Enables the drag-and-drop reordering control on [My Ideas](../features/my-ideas.md).

- `true` (default) — users can reorder their own ideas.
- `false` — the control is hidden.

## Images

Enables image support on gift ideas.

- `false` (default) — no image field.
- `true` — when a link is entered, the application tries to fetch the page's Open Graph or
  Twitter image; a manual image path can also be used.

## Currency settings

Controls how gift values are displayed on list pages.

- **Symbol** — up to 5 characters (the form enforces the limit). Default `$`.
- **Position** — `before` (`$50`) or `after` (`50€`). Default `before`.
- A preview updates as you edit.

There is no automatic space, so to display `USD 50` include the space in the symbol itself.

## Self-registration

Lets people create their own accounts from the login page.

- Enable the checkbox to show **Create New Account**.
- **Joining code** — when set, users must enter it to register. Leave it empty to allow open
  registration.

The value saved here is `ENABLE_SELF_REGISTRATION`; the code is `JOINING_CODE`. See
[Signing in](../features/authentication.md).

:::caution[An empty joining code means open registration]
If you enable self-registration and leave `JOINING_CODE` empty, anyone who can reach the login
page can create an account. Set a code unless the instance is private.
:::

## Public links

Enables or disables the public share-link feature globally (`ENABLE_LINK_SHARING`).

When disabled, the **Public links** entry is hidden from users and the public routes return an
error page. See [Public links](../features/public-links.md).

## Language

Selects the interface language: **English** or **French**. The choice overrides the browser
language and is stored as `LANGUAGE`. Changing it takes effect on the next page load.

## Environment overrides

Every option on this page can be overridden by an environment variable:

:::env
HIDE_PURCHASER=global           # global, disabled, or user_choice.
REORDERING=false                # Show the drag-and-drop reordering control.
IMGENABLED=true                 # Allow images on gift ideas.
CURRENCY_SYMBOL=$               # Up to 5 characters; include a leading space for "USD 50".
CURRENCY_POSITION=after         # before or after the amount.
ENABLE_SELF_REGISTRATION=true   # Allow account creation from the login page.
JOINING_CODE=family2026         # Code required for self-registration.
ENABLE_LINK_SHARING=false       # Allow public share links.
LANGUAGE=fr                     # Interface language: en or fr.
:::

If a saved change appears to have no effect, check the environment first.

## Related pages

::linkbutton[Configuration]{href="../getting-started/configuration.md"}

::linkbutton[Admin dashboard]{href="admin-dashboard.md" variant="secondary"}

::linkbutton[Public links]{href="../features/public-links.md" variant="secondary"}
