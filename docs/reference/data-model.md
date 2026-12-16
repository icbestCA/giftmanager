---
title: Data model
description: The JSON files, fields, and runtime files that store GiftManager state.
---

GiftManager stores everything as plain JSON under the `data/` directory. There is no external
database. Files are rewritten in full when data changes, which is why the deployment must use a
single worker process.

:::filetree
- **data/**
  - `users.json` accounts, guests, shared lists, and share links
  - `ideas.json` every gift idea and its purchase state
  - `settings.json` non-secret admin settings
  - `.env` optional legacy configuration
  - **avatars/**
    - `avatar1.png` … `avatar8.png` built-in avatars
    - `<timestamp>.svg` generated avatars
    - `<timestamp>.<ext>` uploaded avatars
:::

## `users.json`

A single JSON array. It contains regular users, guest accounts, and shared lists.

### Regular user

```json title="users.json"
{
  "username": "alice",
  "password": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "email": "alice@example.com",
  "full_name": "Alice Example",
  "birthday": "1990-04-12",
  "avatar": "avatar3.png",
  "admin": true,
  "groups": ["Family A"],
  "dashboard_user_grouping": "false",
  "assigned_users": {
    "christmas2026": "bob"
  },
  "secret_santa_pool_metadata": {
    "christmas2026": {
      "created_at": "2026-12-01T18:00:00",
      "instructions": "Budget: 50"
    }
  },
  "sharing": {
    "public_links": [
      {
        "token": "qUA-zMTECdUFB1YKo4jRAA",
        "created_at": "2026-12-01 18:00:00",
        "expires_at": "2026-12-31 18:00:00",
        "is_active": true,
        "name": "My list",
        "created_by": "alice",
        "allow_purchases": true,
        "visitor_purchases": []
      }
    ]
  }
}
```

| Field                        | Meaning                                                 |
| ---------------------------- | ------------------------------------------------------- |
| `username`                   | Login name; unique.                                     |
| `password`                   | Argon2id hash. Never a plain-text password.             |
| `email`                      | Used for notifications and OIDC matching. May be empty. |
| `full_name`                  | Display name.                                           |
| `birthday`                   | Free-form date string.                                  |
| `avatar`                     | Filename resolved from `data/avatars/`.                 |
| `admin`                      | Whether the account can access administration pages.    |
| `groups`                     | Family/group labels.                                    |
| `dashboard_user_grouping`    | `"true"` or `"false"`; groups the dashboard by family.  |
| `assigned_users`             | Secret Santa pool name → recipient username.            |
| `secret_santa_pool_metadata` | Pool name → creation time and instructions.             |
| `sharing.public_links`       | Public share links owned by this account or list.       |

### Guest account

```json title="users.json"
{
  "username": "guest_uncle_john",
  "password": "$argon2id$v=19$...",
  "full_name": "Uncle John",
  "admin": false,
  "guest": true,
  "access_type": "people",
  "groups": [],
  "access_users": ["alice", "bob"]
}
```

`access_type` is `family` (uses `groups`) or `people` (uses `access_users`).

### Shared list

```json title="users.json"
{
  "username": "shared_family_vacation",
  "full_name": "Family Vacation",
  "admin": false,
  "guest": false,
  "shared_list": true,
  "list_owner": "alice",
  "list_members": ["alice", "bob"],
  "avatar": "icons/avatar2.png"
}
```

Shared-list entries have no password and cannot sign in. Their username is prefixed with
`shared_` and is used as the `user_id` of the ideas in the list.

## `ideas.json`

A single JSON array of gift ideas.

```json title="ideas.json"
{
  "user_id": "bob",
  "gift_idea_id": 42,
  "gift_name": "Espresso machine",
  "description": "The compact one",
  "link": "https://example.com/product",
  "value": "199",
  "added_by": "alice",
  "bought_by": null,
  "date_bought": null,
  "bought_anonymously": false,
  "image_path": "",
  "custom_fields": {
    "Colour": "Black",
    "Size": "Medium"
  },
  "priority": 1,
  "last_updated": "2026-12-01T18:00:00"
}
```

| Field                | Meaning                                                              |
| -------------------- | -------------------------------------------------------------------- |
| `user_id`            | Owner of the list: a user or a shared-list pseudo-user.              |
| `gift_idea_id`       | Internal identifier, incremented across all ideas.                   |
| `gift_name`          | Title.                                                               |
| `description`        | Free text.                                                           |
| `link`               | Product URL.                                                         |
| `value`              | Displayed with the configured currency; stored as a string.          |
| `added_by`           | Account that created the entry.                                      |
| `bought_by`          | Buyer's username, `visitor:<name>` for public purchases, or `null`.  |
| `date_bought`        | `YYYY-MM-DD HH:MM:SS`; used by the deletion routine.                 |
| `bought_anonymously` | Whether the purchase was marked anonymous.                           |
| `image_path`         | Image reference when images are enabled.                             |
| `custom_fields`      | Arbitrary key/value pairs.                                           |
| `priority`           | Sort order; absent means sorted last.                                |
| `last_updated`       | ISO timestamp of the last edit.                                      |
| `visitor_id`         | Present on public purchases; lets a visitor undo their own purchase. |

## `settings.json`

Non-secret settings saved from the admin panel. The file is created automatically, and missing
keys are backfilled with defaults on startup.

```json title="settings.json"
{
  "SYSTEM_EMAIL": "",
  "DELETE_DAYS": "30",
  "OIDC_SERVER_METADATA_URL": "",
  "OIDC_LOGOUT_URL": "",
  "PRIMARY_OIDC_FIELD": "email",
  "SECONDARY_OIDC_FIELD": "preferred_username",
  "PRIMARY_DB_FIELD": "email",
  "SECONDARY_DB_FIELD": "username",
  "ENABLE_AUTO_REGISTRATION": "false",
  "LOGIN_PAGE_MESSAGE": "No account? Contact a family member to create an account!",
  "ENABLE_DEFAULT_LOGIN": "true",
  "REORDERING": "true",
  "IMGENABLED": "false",
  "ENABLE_LINK_SHARING": "true",
  "ENABLE_SELF_REGISTRATION": "false",
  "JOINING_CODE": "",
  "CURRENCY_SYMBOL": "$",
  "CURRENCY_POSITION": "before",
  "HIDE_PURCHASER": "user_choice",
  "DELETED_IDEA_EMAIL_SUBJECT": "IDEAS DELETED",
  "DELETED_IDEA_EMAIL_BODY": "This idea, '{idea_name}', has been deleted but you already BOUGHT IT.",
  "SECRET_SANTA_EMAIL_SUBJECT": "Your Secret Santa assignment is ready!",
  "SECRET_SANTA_EMAIL_BODY": "Hi {recipient_name}, ..."
}
```

Additional keys may appear depending on how the instance was configured: `LANGUAGE`,
`EMAIL_PROVIDER`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, and legacy
`SMTP_USE_TLS` / `SMTP_USE_SSL`.

:::danger[Secrets are never written here]
`SECRET_KEY`, `MAILJET_API_KEY`, `MAILJET_API_SECRET`, `SMTP_PASSWORD`,
`SMTP_PASSWORD_FILE`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET` are read from the environment
only.
:::

## Runtime files

| File                      | Meaning                                                                  |
| ------------------------- | ------------------------------------------------------------------------ |
| `data/avatars/`           | Avatars copied from `static/icons/` plus generated and uploaded avatars. |
| `last_execution_time.txt` | Last time the deletion routine ran (written in the working directory).   |
| `data/.env`               | Legacy configuration; read only during the one-time migration.           |

## Consistency notes

- There are no transactions. Each change rewrites the affected JSON file.
- Run exactly one Gunicorn worker (the Docker image does). Multiple processes writing the same
  files can lose updates.
- The default `ideas.json` contains a single placeholder idea for the `demo` user; it is replaced
  as soon as real data is used.

:::caution[One writer only]
Because the JSON files are rewritten in full, two processes writing at the same time can lose
updates. Keep `-w 1` in Gunicorn or run a single container against a data folder.
:::

## Related pages

::linkbutton[Configuration]{href="../getting-started/configuration.md"}

::linkbutton[Backups]{href="../getting-started/backups.md" variant="secondary"}

::linkbutton[Routes]{href="routes.md" variant="secondary"}
