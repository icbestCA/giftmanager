---
title: Guest accounts
description: Password-only accounts with limited access to gift lists.
---

Guest accounts give limited, password-only access to people who should be able to browse gift
lists and mark items as bought, but not manage ideas or other users. They are ideal for relatives
and friends who do not need a full account.

Create and manage guests under **Admin Dashboard → Guest Users** (`/manage_guest_users`).

:::caution[Do not use the Users page]
Do not create guests from the regular **Users** page. Guest accounts have dedicated fields and
access rules, and are intentionally excluded from that page.
:::

## Creating a guest

:::steps
1. Enter a **display name**, shown when the guest marks an item as purchased.
2. Set a **password**.
3. Choose an access type: **Access by Family** or **Access Specific People**.
4. Save the account.
:::

The internal username is generated automatically as `guest_<display_name>` (lowercased, spaces
replaced with underscores), with a numeric suffix if needed.

| Field        | Description                                         |
| ------------ | --------------------------------------------------- |
| Display name | Shown when the guest marks an item as purchased.    |
| Password     | Used to sign in.                                    |
| Access type  | **Access by Family** or **Access Specific People**. |

### Access by family

Select one or more families. The guest can see members of those families. This is the simplest
option when the guest should see a whole household.

### Access specific people

Select individual accounts. The guest sees only those people. Use this for a private,
per-person view.

The Families page excludes legacy group names that begin with `guest_`; current guest access is
stored directly on the guest account.

## Signing in

Guests use the **I have a guest password** option on the login page. There is no username.

:::caution[Passwords must be unique]
The application identifies a guest by verifying the submitted password against the stored
Argon2id hash of each guest account. Two guests with the same password cannot be told apart.
:::

The guest button only appears when at least one guest account exists.

## What guests can and cannot do

Guests are subject to the same `login_required` checks as regular users, with an allow-list of
guest-compatible pages.

| Allowed                                           | Not allowed                                    |
| ------------------------------------------------- | ---------------------------------------------- |
| View the gift lists they have access to           | Add, edit, or delete ideas                     |
| Mark items as bought and undo their own purchases | Access **My Ideas**                            |
| Open **Bought items**                             | Create or manage shared lists and public links |
| View their Secret Santa assignment                | Access the admin dashboard                     |

:::danger[Deleting a guest removes their purchases]
Deleting a guest account removes the account **and every idea the guest marked as purchased**.
Gifts the guest did not purchase are left intact. This action cannot be undone, so confirm before
deleting.
:::

## Related pages

::linkbutton[Signing in]{href="authentication.md"}

::linkbutton[Families]{href="families.md" variant="secondary"}

::linkbutton[Gift ideas]{href="gift-ideas.md" variant="secondary"}
