---
title: Public links
description: Share a gift list with an expiring link that guests can open without an account.
---

Public links expose a gift list through a shareable URL without requiring the visitor to sign in.
The feature can be used for personal lists and for shared lists, and can be disabled globally.

Enable or disable the feature under
[Advanced settings](../administration/advanced.md) (`ENABLE_LINK_SHARING`). When disabled, the
dashboard hides the entry point and the public routes return an error page.

## Creating a link

Open **Public links** from the dashboard (`/manage_sharing`). For a personal list, you manage
your own links. For a shared list, any member can manage that list's links by adding
`?for=<shared-list-username>` to the management page.

:::steps
1. Enter a **name** to tell links apart.
2. Set how many **days** the link stays valid.
3. Choose whether visitors may **mark items as bought**.
4. Save and copy the generated share URL.
:::

| Option          | Description                                |
| --------------- | ------------------------------------------ |
| Name            | A label to tell links apart.               |
| Valid for       | Number of days before the link expires.    |
| Allow purchases | Whether visitors can mark items as bought. |

Each link receives a random token. The share URL is built from the incoming protocol, so it
respects `X-Forwarded-Proto` when the application runs behind a reverse proxy.

## Managing links

From the same page you can:

- **Deactivate / activate** a link without deleting it;
- **Extend** a link's expiry by a number of days;
- **Delete** a link.

## What visitors see

The public page is available at `/shared/<token>`.

| Condition                        | Response                        |
| -------------------------------- | ------------------------------- |
| Feature disabled                 | Expired-link page with HTTP 404 |
| Token unknown                    | Expired-link page with HTTP 404 |
| Link inactive or past its expiry | Expired-link page with HTTP 410 |
| Valid link                       | The list, sorted by priority    |

Visitor purchases are only offered when the link was created with **Allow purchases**.

### Visitor purchases

When purchases are allowed:

1. The visitor enters a name before marking an item as bought.
2. The item is stored with `bought_by` set to `visitor:<name>` and a generated `visitor_id`.
3. The link records the purchase in its `visitor_purchases` list.
4. The visitor's browser remembers their `visitor_id`, so they can undo **only their own**
   purchases.

A visitor cannot undo a purchase made by someone else, and the endpoints return an error if the
link has expired or purchases are not allowed.

:::tip[Short-lived links are safer]
Set the shortest expiry that works for the occasion, and deactivate a link as soon as the gift
has been bought. The link token is the only thing protecting the list.
:::

## Administration

Administrators control the feature globally through `ENABLE_LINK_SHARING`. There is no separate
per-user permission: any signed-in user can create links for lists they own or belong to, as long
as the feature is enabled.

## Related pages

::linkbutton[Shared lists]{href="shared-lists.md"}

::linkbutton[Gift ideas]{href="gift-ideas.md" variant="secondary"}

::linkbutton[Advanced settings]{href="../administration/advanced.md" variant="secondary"}
