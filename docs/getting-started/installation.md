---
title: Installation
description: Deploy GiftManager with Docker Compose, docker run, or Python and Gunicorn.
---

GiftManager is distributed as a Docker image and can also be run directly with Python and
Gunicorn. In every case the application listens on port `5000` inside its environment and stores
its state in the directory mounted at `/app/data`.

## Requirements

- A Docker host (Linux, macOS, or Windows) for the container deployment, **or** Python 3.11+
  with `pip` for the manual deployment.
- A persistent directory for the `data/` volume.
- A private, random `SECRET_KEY` used to sign session cookies.

:::caution[Keep the data folder]
Mount a host directory to `/app/data`. Without it, recreating the container loses users, ideas,
and settings.
:::

## Container images

Images are published on Docker Hub as `icbest/giftmanager`. Multi-architecture images (`amd64`
and `arm64`) are available under the same tag.

| Tag                         | Description                                                  |
| --------------------------- | ------------------------------------------------------------ |
| `icbest/giftmanager:latest` | Most recent release :badge[Recommended]{variant="secondary"} |
| `icbest/giftmanager:vX.Y.Z` | A pinned release, for example `v2.10.0`                      |

The interface language is selected at runtime (English or French) under
**Administration → Advanced → Language**; it is not a separate image. See
[Configuration](configuration.md) for the `LANGUAGE` setting.

## Docker Compose (recommended)

:::steps
1. Copy the `docker-compose.yml` file from the repository to the machine that will host the
   application.

2. Create a `.env` file next to `docker-compose.yml` containing a private `SECRET_KEY`. Do not
   commit this file.

   ```sh
   python3 -c 'import secrets; print("SECRET_KEY=" + secrets.token_hex(32))' > .env
   ```

3. Point the data volume at a folder that will survive container upgrades.

   ```yaml
   volumes:
     - ./data:/app/data
   ```

   On Windows, an absolute path is usually clearer, for example
   `C:/Users/user1/documents/giftmanager-data:/app/data`.

4. Set the published port.

   ```yaml
   ports:
     - "8080:5000"
   ```

5. Optionally configure email delivery by uncommenting either the SMTP or Mailjet block. See
   [Email](../administration/email.md) and [Configuration](configuration.md#email).

6. Start the stack.

   ```sh
   docker compose up -d
   docker compose logs -f
   ```
:::

:::caution[Recreate after changing the environment]
Environment variables are read when the container starts. After changing any of them, apply the
new value with `docker compose up -d --force-recreate`.
:::

Continue with [First-time setup](setup.md).

## Docker run

```sh
docker run -d \
  --name giftmanager \
  -p 8080:5000 \
  -e SECRET_KEY="your-private-random-value" \
  -v /path/to/data:/app/data \
  icbest/giftmanager:latest
```

- Replace `8080` with the host port you want to expose.
- Mount a host directory to `/app/data` so users, ideas, and settings survive upgrades.
- Pass secrets such as `SECRET_KEY` with `-e`.

When upgrading, create a new container mounted to the same data folder; do not delete the data
directory.

## Python and Gunicorn (Linux)

:::steps
1. Download or clone the repository and enter its root directory.

2. Install the dependencies.

   ```sh
   pip install -r requirements.txt
   ```

3. Export at least the required secret.

   ```sh
   export SECRET_KEY="your-private-random-value"
   ```

4. Start Gunicorn from the directory containing `app.py`.

   ```sh
   gunicorn app:app -w 1 --threads 4 -b 0.0.0.0:8080
   ```
:::

:::danger[Use exactly one worker]
`-w 1` keeps a single worker. The JSON storage is not safe for concurrent writers across
processes, so multiple workers can lose updates. Use `--threads` for concurrency instead.
:::

- `--threads 4` allows concurrent request handling within that worker.
- `-b 0.0.0.0:8080` is the listening address and port.
- `app:app` is the module and Flask application object.

## Container runtime parameters

The Docker image runs Gunicorn and exposes two optional variables.

:::env
GUNICORN_THREADS=4            # Number of request-handling threads in the worker.
GUNICORN_BIND=0.0.0.0:5000    # Address and port Gunicorn binds to inside the container.
:::

```sh
docker run -d \
  -p 80:80 \
  -e GUNICORN_THREADS=4 \
  -e GUNICORN_BIND=0.0.0.0:80 \
  -e SECRET_KEY="your-private-random-value" \
  -v ./data:/app/data \
  icbest/giftmanager:latest
```

## Next steps

::linkbutton[Configuration]{href="configuration.md"}

::linkbutton[First-time setup]{href="setup.md" variant="secondary"}

::linkbutton[Backups]{href="backups.md" variant="secondary"}
