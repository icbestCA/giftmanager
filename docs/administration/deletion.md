---
title: Deletion
description: Automatically remove old purchased gift ideas after a configurable number of days.
---

GiftManager can automatically remove purchased gift ideas after a configurable number of days.
This keeps old, already-bought entries from accumulating year after year.

Only ideas that have a `date_bought` timestamp older than the threshold are removed. Ideas that
were never purchased are never deleted by this routine.

## Retention period

The threshold is `DELETE_DAYS`, default `30`. Change it from **Admin Dashboard → Deletion Script**
(`/delete_old_gift_ideas`). The page also lets you run the cleanup immediately. Changes apply
without a restart.

Environment variables take priority: if `DELETE_DAYS` is set in the environment, the value saved
in the admin panel is ignored.

## Running the cleanup

You can trigger cleanup in two ways:

- **Deletion Script** page, by submitting the form. The page reports how many ideas were
  removed.
- The `/rundl` route, for automation. It performs the same deletion and returns a short result
  page.

:::steps
1. Set `DELETE_DAYS` to the retention period you want.
2. Open **Admin Dashboard → Deletion Script**.
3. Submit the form to run cleanup now, or call `/rundl` from your scheduler.
4. Check the reported count and the application logs.
:::

:::danger[`/rundl` is unauthenticated]
`/rundl` has no authentication check in the application. If you expose it, restrict it at the
reverse proxy (for example, allow only your scheduler's address) or avoid using it and trigger
deletion through the admin page instead.
:::

## What is removed

- Ideas with `date_bought` older than `DELETE_DAYS` are removed from `ideas.json`.
- Nothing else is changed: users, settings, shared lists, and Secret Santa pools are untouched.

:::note[Last execution time]
The routine also writes the last execution time to `last_execution_time.txt` in the working
directory.
:::

## Related pages

::linkbutton[Configuration]{href="../getting-started/configuration.md"}

::linkbutton[Gift ideas]{href="../features/gift-ideas.md" variant="secondary"}

::linkbutton[Admin dashboard]{href="admin-dashboard.md" variant="secondary"}
