---
title: My Ideas
description: The private view of the gift ideas you added yourself.
---

**My Ideas** is the private view of the gift ideas you added yourself. It is the only way to
edit your own entries without revealing their purchase status.

## What it shows

The page lists ideas where both of the following are true:

- the idea belongs to your list (`user_id` is you), and
- you are the person who added it (`added_by` is you).

:::note[Purchase status is hidden]
Purchase information is hidden on this page. You cannot see whether someone has already bought
an item, which keeps the surprise intact.
:::

If you have not added any ideas, the page shows the empty-state screen instead of an empty list.

## Reordering

When `REORDERING` is enabled (the default), the page shows a **reorder** control. Drag entries
to change their priority.

- Priorities are saved through `/update_order`.
- Clearing a priority removes the `priority` field from the idea.
- The resulting order is what other people see on your gift list.

Administrators can disable the control under
[Advanced settings](../administration/advanced.md).

:::caution[Shared lists cannot be reordered]
Reordering is only available for personal lists. Shared lists keep their own order. See
[Shared lists](shared-lists.md).
:::

## Relationship to other pages

- [Gift ideas](gift-ideas.md) — the general model and purchase behaviour.
- [Bought items](bought-items.md) — everything you have marked as purchased for others.

## Related pages

::linkbutton[Gift ideas]{href="gift-ideas.md"}

::linkbutton[Bought items]{href="bought-items.md" variant="secondary"}

::linkbutton[Advanced settings]{href="../administration/advanced.md" variant="secondary"}
