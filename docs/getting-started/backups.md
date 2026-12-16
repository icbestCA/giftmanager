---
title: Backups
description: Which GiftManager files hold your data, how to back them up, and how to restore them.
---

All application state lives in the directory mounted at `/app/data` (the `data/` folder next to
`app.py` for a manual deployment). Back up that folder to preserve everything.

## What to back up

:::filetree
- **data/**
  - `users.json` accounts, families, guest access, shared-list membership, Secret Santa assignments, and public links
  - `ideas.json` all gift ideas, purchase state, priorities, images, and custom fields
  - `settings.json` non-secret application settings saved from the admin panel
  - `avatars/` uploaded avatars and generated SVG avatars
  - `.env` legacy configuration, if it still exists
:::

The minimum viable backup is `users.json`, `ideas.json`, and `settings.json`. Include
`data/avatars/` if you want uploaded and generated avatars restored too.

:::caution[Secrets are not in the data folder]
Secrets such as `SECRET_KEY`, Mailjet keys, SMTP credentials, and OIDC client credentials are
**not** stored in these files. Keep a separate record of any environment variables you set.
:::

## Restoring

:::steps
1. Stop the container (or Gunicorn process).
2. Restore the files and folders into the same `data/` directory that is mounted into the
   application.
3. Start the application again.
:::

If `users.json` and `ideas.json` are present, they are loaded as-is; the application will not
re-run first-time setup. If `settings.json` is missing, it is recreated from defaults and any
legacy `data/.env` values on the next start.

## Example

```sh
# Back up a Docker deployment
docker stop giftmanager
tar czf giftmanager-backup-$(date +%F).tar.gz -C /path/to/giftmanager-data .
docker start giftmanager
```

For Docker Compose, the same applies to the host folder mapped to `/app/data`. Keeping the data
folder outside the container is what makes upgrades safe: create a new container mounted to the
same folder instead of deleting the old data.

:::tip[Back up before every upgrade]
Take a copy of the data folder before pulling a new image. It is the fastest way back if a release
does not behave as expected.
:::

## Related pages

::linkbutton[Installation]{href="installation.md"}

::linkbutton[Configuration]{href="configuration.md" variant="secondary"}

::linkbutton[Data model]{href="../reference/data-model.md" variant="secondary"}
