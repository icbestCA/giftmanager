---
title: Families
description: Group accounts into families or circles to control who can see whom.
---

Families (called **groups** internally) control who can see whom. They are the main privacy
mechanism between households or circles that share one GiftManager instance.

Open **Admin Dashboard → Families** (`/families`). Only administrators can access this page.

## Creating a group

:::steps
1. Enter a **group name**.
2. Select at least one account to assign it to.
3. Submit **Add Group**.
:::

:::note[Groups live on users]
A group is not a separate object: it exists only as a label stored on the selected users. A
group with no members therefore does not persist. Users can belong to several groups at once.
:::

## Managing membership

The **Manage Existing Groups** table shows every group and every account. Tick the cells to add
or remove membership, then **Save Changes**. Unticking a group for all users removes that group
from the system.

Legacy group names beginning with `guest_` are hidden from this page.

## How groups affect visibility

| Situation                            | Result                                                                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| A user belongs to no group           | They see every non-guest user, and are visible to everyone.                                                               |
| A user belongs to one or more groups | They see people who share at least one group with them, plus people who belong to no group.                               |
| Two users share no group             | They cannot reach each other through the interface.                                                                       |
| A direct URL is used                 | A user in a different group can still open another person's list by URL, but the person is not listed in their dashboard. |

People who belong to no group act as a shared pool: they appear in everyone's dashboard and can
see everyone.

:::tip[Groups are not a hard boundary]
A group controls what appears in the dashboard, not access to a direct URL. Treat it as
convenience and privacy by default, not as a security boundary.
:::

## Guest access and groups

Guest accounts can be granted visibility **by family** instead of by individual person. In that
mode, the guest sees members of the selected families. See
[Guest accounts](guest-accounts.md).

## Related pages

::linkbutton[Users]{href="users.md"}

::linkbutton[Guest accounts]{href="guest-accounts.md" variant="secondary"}

::linkbutton[Gift ideas]{href="gift-ideas.md" variant="secondary"}
