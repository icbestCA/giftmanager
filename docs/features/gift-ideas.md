---
title: Gift ideas
description: Add, edit, delete, and purchase gift ideas in GiftManager.
---

A gift idea is a wish-list entry attached to a person (or a shared list). Other people can view
the list, mark items as purchased, and — where permitted — add or edit entries.

## Where ideas live

Each idea is stored in `data/ideas.json` and belongs to a `user_id`. Every person has their own
list; shared lists are stored as special users, so their ideas use the shared list's identifier
as `user_id`.

The dashboard shows the people you are allowed to see. Selecting a person opens their gift
ideas.

:::tip[Your own card goes to My Ideas]
Selecting **your own** card redirects to [My Ideas](my-ideas.md), so you never see which of your
gifts have already been purchased. If a list has no ideas, the application shows the empty-state
page instead.
:::

## Idea fields

| Field         | Notes                                                                                                                                          |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Name          | Title of the gift. Required.                                                                                                                   |
| Description   | Free text. Optional.                                                                                                                           |
| Link          | URL to the product. Optional.                                                                                                                  |
| Value         | Price/amount, displayed with the configured currency symbol and position. Optional.                                                            |
| Image         | Only available when `IMGENABLED` is enabled. The application tries to fetch the link's Open Graph image; a manual image path can also be used. |
| Custom fields | Any number of key/value pairs.                                                                                                                 |
| Added by      | The account that created the entry.                                                                                                            |
| Priority      | Manual ordering value used to sort the list.                                                                                                   |
| Last updated  | Timestamp refreshed whenever the idea is edited.                                                                                               |

## Adding an idea

:::steps
1. Select **Add ideas** on the dashboard.
2. Choose the person the gift is for.
3. Fill in the fields and save.
:::

The list of people you can add ideas for follows the same visibility rules as the dashboard:

- if you belong to no family groups, you can see and target every non-guest user;
- if you belong to one or more groups, you can see people who share a group with you, plus
  people who belong to no group;
- guest accounts are never shown as targets.

## Editing and deleting

An idea can be edited or deleted by:

- the user who added it (`added_by`), **or**
- the owner of the list it belongs to (`user_id`), **or**
- a member of the shared list that owns it.

The delete button is only rendered for ideas the current user is allowed to modify. Deletion is
performed with an HTTP `DELETE` request.

:::note[Deleting a purchased idea]
If the idea has already been purchased, deleting it triggers the
[deleted-idea email](../administration/email.md) to the buyer, when email is configured.
:::

## Marking items as purchased

On someone else's list, each idea has a purchase control.

- Marking an item records the current user as `bought_by` and stores a `date_bought` timestamp.
- If the idea was already purchased, the application reports that it has already been bought
  (and does not overwrite the original buyer).
- Only the buyer can undo a purchase. Marking an item as not bought removes the timestamp.
- When `HIDE_PURCHASER` is `global`, or the purchase was made anonymously, other users see the
  buyer as **Anonymous**. You always see your own purchases correctly.

Anonymous purchasing is offered when `HIDE_PURCHASER` is `user_choice`.

## Ordering

Ideas are sorted by `priority`, then by their internal id. Items without a priority sort after
items with one. The order set from [My Ideas](my-ideas.md) controls the order other people see.

## Related pages

::linkbutton[My Ideas]{href="my-ideas.md"}

::linkbutton[Bought items]{href="bought-items.md" variant="secondary"}

::linkbutton[Shared lists]{href="shared-lists.md" variant="secondary"}

::linkbutton[Email]{href="../administration/email.md" variant="secondary"}
