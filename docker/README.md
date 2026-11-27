# CVE Watch — Docker deployment

~75 MB image, no compiler and no build cache inside. First build ~20 s,
rebuild after a code change < 1 s.

## Requirements

Docker 20.10+ (BuildKit on by default) and the Compose plugin.

```bash
docker --version && docker compose version
```

## Start

From the **project root** (not from this folder):

```bash
docker compose -f docker/docker-compose.yml up -d --build
```

Then open http://127.0.0.1:6060

On first start, the application downloads the CVEs in the background (~1 min):
the interface is usable right away, and progress is shown in the top right.

## Without Compose

```bash
# from the project root
docker build -f docker/Dockerfile -t veille-cve .

docker run -d --name veille-cve \
  -p 127.0.0.1:6060:6060 \
  -v veille-data:/app/data \
  veille-cve
```

## Updating after a code change

```bash
# from the project root
docker compose -f docker/docker-compose.yml up -d --build
```

Compose rebuilds the image and recreates the container **only if the image changed**.
Thanks to the layer order, only the code copy is redone: under a second.
The data volume is left untouched.

If nothing seems to be picked up:

```bash
# check the container really runs the fresh image
docker inspect -f '{{.Image}}' veille-cve
docker images -q veille-cve:latest          # both must match

# force the container to be recreated
docker compose -f docker/docker-compose.yml up -d --build --force-recreate

# rebuild ignoring the cache entirely
docker compose -f docker/docker-compose.yml build --no-cache
docker compose -f docker/docker-compose.yml up -d
```

## Options

Set them in `docker-compose.yml` (the `environment` section) or with `-e`:

| Variable | Default | Role |
|---|---|---|
| `VEILLE_DAYS` | `5` | History kept, in days |
| `NVD_API_KEY` | – | [Free](https://nvd.nist.gov/developers/request-an-api-key) NVD key: searches ~8× faster |
| `GITHUB_TOKEN` | – | Avoids the GitHub rate limit (Trending page) |
| `VEILLE_PORT` | `6060` | Port **inside** the container; to change the published port, edit `ports:` |

`VEILLE_HOST` is `0.0.0.0` in the image (required to reach the app from outside the container).
What is actually exposed is controlled by `ports:`, not by this variable.

## Handy commands

```bash
docker compose -f docker/docker-compose.yml logs -f       # follow the logs
docker compose -f docker/docker-compose.yml restart        # restart (refreshes today's CVEs)
docker compose -f docker/docker-compose.yml up -d --build  # rebuild after a code change
docker compose -f docker/docker-compose.yml down           # stop (the volume is kept)
docker compose -f docker/docker-compose.yml down -v        # stop AND delete the data
```

## Data

The SQLite database lives in the named volume `docker_veille-data`, mounted at `/app/data`.
It survives `down`, rebuilds and version changes.

```bash
# backup
docker run --rm -v docker_veille-data:/data -v "$PWD":/out alpine \
  tar czf /out/veille-data.tar.gz -C /data .
```

A **named** volume is recommended: with a bind mount (`-v ./data:/app/data`),
the container runs unprivileged (uid 100) and may not be allowed to write
into the host folder.

## Security

- The port is published on `127.0.0.1` only: the application has **no
  authentication**. Only expose it on the network knowingly.
- The container runs as an unprivileged user (`veille`, uid 100).
- Searches are sent to the NVD and to GitHub: worth keeping in mind on an engagement.

## Design choices

- **Alpine**: `ijson` ships `musllinux` wheels, so nothing has to be compiled
  despite its C extension. That avoids shipping gcc.
- **Two stages**: dependencies are installed into a throwaway virtualenv;
  only the finished virtualenv is copied over. No pip and no cache in the final image.
- **Layer order**: `requirements.txt` is copied and installed before the code,
  so a code change does not reinstall the dependencies.
- **Mounted pip cache** (`--mount=type=cache`): rebuilds re-download nothing.
- **`.dockerignore`** (at the project root, not here — Docker only reads it from
  the build context): excludes `data/` (~120 MB) and `.venv/`, so the context sent
  to the daemon is just the code.
- **Flask's built-in server**, single process: the background update thread must
  stay unique. A multi-worker server would start several concurrent updates.
