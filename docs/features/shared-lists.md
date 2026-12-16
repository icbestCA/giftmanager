---
title: Shared lists
description: Gift lists owned by several people, with shared editing and public links.
---

A shared list is a gift list owned by several people. It is useful for a group gift, an office
exchange, or a family vacation wish list where any member should be able to add and update ideas.

Open **Shared Lists** from the dashboard menu (`/manage_shared_lists`). Any signed-in,
non-guest user can create a list. Guests cannot access this page.

## Creating a list

:::steps
1. Enter a **list name**.
2. Choose an avatar for the list.
3. Select the members.
4. Submit **Create Shared List**.
:::

The creator is always added as a member and becomes the **owner**. The list is stored as a
pseudo-user whose username is derived from the list name (`shared_<sanitized-name>`), which lets
its ideas behave exactly like a normal person's list.

## Membership and permissions

| Role       | Can do                                                                         |
| ---------- | ------------------------------------------------------------------------------ |
| Any member | View the list, add ideas, edit ideas, delete ideas, manage public share links. |
| Owner      | Everything above, plus edit the member list and delete the list.               |

Membership edits and deletion are restricted to the owner. When editing members, the owner is
kept on the list automatically.

The list appears on the dashboard and in the Shared Lists page for its members. Members open it
like any other person's list. There is no ranking of ownership beyond the single `list_owner`
field.

## Gift ideas in a shared list

Ideas in a shared list use the shared list's pseudo-user as their `user_id`. Because membership
is checked when editing or deleting, any member can modify any idea in the list — the "added by"
field is not used to restrict shared-list edits.

:::caution[Reordering is not supported]
The drag-and-drop control is only available on [My Ideas](my-ideas.md). Shared lists keep their
own order.
:::

## Public sharing

Any member can create public links for the shared list from **Public links**. See
[Public links](public-links.md).

## Related pages

::linkbutton[Gift ideas]{href="gift-ideas.md"}

::linkbutton[Public links]{href="public-links.md" variant="secondary"}

::linkbutton[Users]{href="users.md" variant="secondary"}
