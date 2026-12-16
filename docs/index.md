---
title: GiftManager
description: Self-hosted, family-oriented gift lists for coordinating gifts, purchases, and Secret Santa exchanges.
---

GiftManager is a self-hosted, family-oriented gift list application. It lets households keep
track of gift ideas for one another, coordinate purchases without spoiling surprises, organize
Secret Santa exchanges, and share lists with guests or the public.

::linkbutton[Get started]{href="getting-started/installation.md"}

::linkbutton[Configuration]{href="getting-started/configuration.md" variant="secondary"}

::linkbutton[Live demo]{href="https://giftmanagerdemo.pages.dev/" variant="secondary"}

## Explore the documentation

::::cards
:::card[Getting started]{href="getting-started/installation.md"}
Install with Docker Compose, `docker run`, or Python, then create the first administrator.
:::

:::card[Using GiftManager]{href="features/authentication.md"}
Signing in, gift ideas, families, shared lists, public links, and Secret Santa.
:::

:::card[Administration]{href="administration/admin-dashboard.md"}
Email, OIDC, deletion, privacy, currency, and every other setting.
:::

:::card[Reference]{href="reference/data-model.md"}
The JSON data model and the complete list of HTTP routes.
:::
::::

## Quick start

You need a private `SECRET_KEY` and a persistent folder for `data/`.

```sh
docker run -d \
  --name giftmanager \
  -p 8080:5000 \
  -e SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  -v /path/to/giftmanager-data:/app/data \
  icbest/giftmanager:latest
```

:::steps
1. Open [http://localhost:8080](http://localhost:8080).
2. Create the first administrator.
3. Continue with [First-time setup](getting-started/setup.md).
:::

:::tip[For production]
Use Docker Compose behind a reverse proxy. See [Installation](getting-started/installation.md) for
a complete deployment, and [Backups](getting-started/backups.md) before you upgrade.
:::

## How it is built

GiftManager is a single Flask service with a server-rendered frontend. All state lives in plain
JSON files inside the mounted `data/` directory, which keeps backups simple and the deployment
portable.

| Layer          | Stack                                                       |
| -------------- | ----------------------------------------------------------- |
| Backend        | Flask, Gunicorn, Argon2id password hashing                  |
| Frontend       | Jinja templates, Tailwind CSS, progressive web app manifest |
| Storage        | JSON files (`users.json`, `ideas.json`, `settings.json`)    |
| Authentication | Local accounts, guest passwords, and OpenID Connect (OIDC)  |
| Languages      | English and French                                          |

## Screenshots

:::details[Show screenshots]
::image[The dashboard with the people you can see]{src="assets/screenshot-1.png" caption="The dashboard lists the people whose lists you can open."}

::image[A gift list with ideas]{src="assets/screenshot-2.png" caption="Gift ideas, with purchase controls on someone else's list."}

::image[Adding a gift idea]{src="assets/screenshot-3.png" caption="Adding an idea, including custom fields and an optional image."}

::image[Secret Santa assignments]{src="assets/screenshot-4.png" caption="A Secret Santa pool with assignments and instructions."}

::image[Shared lists and public links]{src="assets/screenshot-5.png" caption="Shared lists and expiring public links."}

::image[The admin dashboard]{src="assets/screenshot-6.png" caption="The administration area."}
:::

## Project links

::linkbutton[Source code]{href="https://github.com/icbestCA/giftmanager"}

::linkbutton[Docker Hub]{href="https://hub.docker.com/r/icbest/giftmanager" variant="secondary"}

::linkbutton[Live demo]{href="https://giftmanagerdemo.pages.dev/" variant="secondary"}

## Support

Open an issue on the [GitHub repository](https://github.com/icbestCA/giftmanager) for bug reports
and feature requests. For direct support, contact **techsupport@icbest.ca**.
