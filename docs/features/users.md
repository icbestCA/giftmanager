---
title: Users
description: Manage regular GiftManager accounts from the admin dashboard.
---

The **Users** page in the admin dashboard (`/users`) manages regular accounts. Guests and
shared lists are managed elsewhere and do not appear in this table.

## What you can do

| Action       | Description                                                                                          |
| ------------ | ---------------------------------------------------------------------------------------------------- |
| Edit         | Change the full name, email, password, and avatar. Leaving the password empty keeps the current one. |
| Toggle admin | Grant or revoke administrator rights.                                                                |
| Delete       | Remove the account and its membership in shared lists.                                               |

Saving an edited user also updates the same record everywhere it is referenced.

## Safeguards

For the currently signed-in administrator, the **Delete** button and the admin toggle are
disabled, so you cannot delete your own account or revoke your own admin rights through the
interface.

:::caution[These accounts are managed elsewhere]
Guest accounts and shared lists are not regular users. Create guests under
[Guest accounts](guest-accounts.md) and lists under [Shared lists](shared-lists.md); neither is
shown on this page.
:::

## Avatars

From the edit panel you can upload an image or generate a random SVG avatar. Uploaded images are
resized to a maximum of 512×512 and stored in `data/avatars/`. Generated avatars that are never
assigned are cleaned up automatically.

## Related pages

::linkbutton[Families]{href="families.md"}

::linkbutton[Guest accounts]{href="guest-accounts.md" variant="secondary"}

::linkbutton[Adding users during setup]{href="../getting-started/setup.md" variant="secondary"}
