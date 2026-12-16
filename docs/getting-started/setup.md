---
title: First-time setup
description: Create the first administrator account and open the GiftManager admin panel.
---

On its first start, GiftManager creates the data directory structure and prepares empty
`users.json` and `ideas.json` files. No data is written until the first administrator is
created.

## Setup flow

:::steps
1. **Open the application.** Browse to the root URL (`/`) after starting the container or
   Gunicorn process.

   - **If no users exist**, the application redirects to `/setupadmin`.
   - **If users already exist** (for example after a restore), the login page is shown.

2. **Create the administrator.** At `/setupadmin`, provide the first account:

   - username
   - password
   - email
   - full name
   - birthday

   The account is created with administrator rights. Once any user exists, the setup page is
   disabled and redirects to the login page.

3. **Sign in.** Log in with the account you just created. The dashboard is divided into:

   - a **menu** with your profile, password, email, shared lists, public links, theme, and the
     admin dashboard link (administrators only);
   - the list of people you can see, each linking to their gift ideas.

4. **Configure the application.** Open **Admin Dashboard** (`/admin`) from the dashboard menu.
:::

:::caution[The first account is permanent]
Once any user exists, `/setupadmin` is disabled. If you restore a backup that contains users,
you will sign in normally instead of running setup again.
:::

## What you can configure

From the admin dashboard you can:

- manage users, families, guest accounts, and shared list visibility;
- configure email notifications;
- change the login message;
- set up OIDC;
- configure the deletion routine;
- change currency, images, reordering, self-registration, public links, privacy, and language.

Some settings take effect immediately; OIDC credentials and email backend changes require a
restart. See [Configuration](configuration.md) for the full list.

## Next steps

::linkbutton[Configuration]{href="configuration.md"}

::linkbutton[Backups]{href="backups.md" variant="secondary"}

::linkbutton[Signing in]{href="../features/authentication.md" variant="secondary"}

::linkbutton[Admin dashboard]{href="../administration/admin-dashboard.md" variant="secondary"}
