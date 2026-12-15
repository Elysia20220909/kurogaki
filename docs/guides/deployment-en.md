# Deployment and other installation methods

> [日本語](deployment.md) · English
>
> The standard entry point of this extension is `./scripts/dev/local-start.sh` (["First run" in the README](../../README.en.md#first-run)). This document collects the other configurations.

## The configuration that uses the upstream image (`docker-compose.yml`)

The existing `docker-compose.yml` is a reference configuration that assumes the upstream image. It does not pull an image by default: an image published by a third party would receive the database connection details and the API keys, so if you use it, set `LIMINWALL_IMAGE` to a name pinned by digest (`name@sha256:…`). In this setup `jwt.key` (the key that signs logins and encrypts stored API keys) lives in its own volume, `liminwall-keys`. The key stays in that volume only with an image built from this fork's code: the upstream image does not read the key location setting (`LIMINWALL_KEY_DIR`), so with it the key is replaced every time the container is recreated. If you already run this setup, carry the key over before recreating the container (see "コンテナで動かすとき" in [RFC 0006](../rfcs/0006-secrets-at-rest.md), Japanese). `install.sh` does not install Docker for you, and the database it creates is published on `127.0.0.1` only. To run or deploy the extension's features from source, choose the script above, which uses `deploy/docker/Dockerfile.local` and `deploy/compose/local.yml`. This project does not guarantee that the upstream image or releases are still distributed.

## Other installation methods

The legacy install script (`./install.sh`) and precompiled binaries remain available, but **`./scripts/dev/local-start.sh`** is the standard entry point for deploying and running Liminwall.

The manual source build below is a reference procedure for developers who manage Go, Node.js, and PostgreSQL themselves. Unlike the standard Docker path, it requires you to provide the database connection and the execution tools separately.
- **Single-binary build from source:**

  ```bash
  cd web && npm ci && npm run build:static && cd ..   # 1) static frontend build
  rm -rf internal/core/server/webui/dist && mkdir -p internal/core/server/webui/dist && cp -a web/out/. internal/core/server/webui/dist/   # 2) sync into the embed directory (avoids nesting on rebuild)
  CGO_ENABLED=0 go build -tags embedui -o liminwall ./cmd/liminwall   # 3) compile with the frontend embedded
  ./start.sh                                          # → http://localhost:8787
  ```

> The `npm ci` in step 1) installs the devDependencies the build needs (e.g. `@tailwindcss/postcss`). If your shell has `NODE_ENV=production` set, `npm ci` skips devDependencies and the build fails with `Error: Cannot find module '@tailwindcss/postcss'`; in that case install with `npm ci --include=dev`.

> Launch with `start.sh` (`start.bat` on Windows) rather than running `./liminwall` directly. That script is a supervisor that restarts the program based on its exit code, and it also handles the UI's "one-click update."

> To use it from another PC or a smartphone, listen on HTTPS. `./start.sh -addr :8787 -tls-auto` creates a self-signed certificate automatically and serves HTTPS. See [transport encryption](../security/transport-encryption.md) (Japanese) for details.

The in-app one-click update checks only the official GitHub Release (`/releases/latest`) of this repository, [Elysia20220909/liminwall](https://github.com/Elysia20220909/liminwall/releases). When there is no official release yet, it shows only "まだ正式なリリースがありません" (no official release yet) and no global-proxy hint. It shows the same when the repository is private (it checks without authentication, so the one-click update works only for a public repository). The proxy hint appears only when GitHub actually cannot be reached.

The assets it accepts match what `./scripts/release/build.sh --release` produces: for tag `v1.2.3`, `liminwall-1.2.3-<os>-<arch>.zip` (without the leading `v`) and a `SHA256SUMS` file listing each zip. Drafts and prereleases are not covered by `releases/latest`. The publishing procedure is in [the release section of MAINTAINING.en.md](../project/MAINTAINING.en.md#9-the-release-pipeline).

When you call the update API directly, give `POST /api/update/apply` a JSON body naming the tag you obtained from the confirmation screen or `/api/update/check`, in the form `{"target":"v1.2.3"}`. If the tag changed after you checked, review the latest content before running it again.

## Reverse-proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are both served by the same backend port (default `:8787`), and the live activity stream connects **same-origin** by default. So there is no need to set `NEXT_PUBLIC_SSE_BASE` separately: expose only 443 to the public network and keep 8787 internal.

To prevent DNS rebinding, the API does not respond to Host names other than IP addresses and `localhost`. Set the public name the reverse proxy forwards (for example `liminwall.example.com`) in the `LIMINWALL_ALLOWED_HOSTS` environment variable (comma-separated). Without it, the API returns 403 and logs the rejected Host. The backend listens on `127.0.0.1:8787` by default, so specify `-addr` explicitly when a proxy on another host connects to it.

Login and password change are limited per client (five failures in a row start a lockout, from 30 seconds up to 15 minutes). By default the client is the address of the connection itself, and headers such as `X-Forwarded-For` are not read, because the sender can write anything in them. Behind a reverse proxy every user therefore has the proxy's address, and one person's failures lock everyone out. To prevent this, set the addresses or CIDR ranges of the reverse proxies that connect to Liminwall in the `LIMINWALL_TRUSTED_PROXIES` environment variable (comma-separated, for example `10.0.0.5`).

- Only for connections from those ranges, `X-Forwarded-For` is read from the right, and the first address outside the ranges is the client. With several proxies in a row, list every one of them.
- Configure the reverse proxy to append the address of the connection it received to `X-Forwarded-For`, or to overwrite the header (Nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`; Caddy does so by default). A proxy that only passes the user's own header through gives no protection.
- When the header is missing, cannot be read, or names only addresses inside the ranges, the address of the connection itself is used.
- List the proxies only. If a range also covers users (a whole office LAN, for example), those users can write the header and escape the limit.
- When the proxy runs on the same host and connects from `127.0.0.1` (or `::1`), list that address. Every process on the same host can then connect to Liminwall, write the header, and be counted against whatever address it writes. If the host has users or processes you do not trust, have the proxy connect from another address.
- A value that cannot be read stops the start. Host names are not accepted. A range that covers every address (`0.0.0.0/0`, `::/0`) also stops the start.
- Only this login limit uses the setting. Other checks, such as the Host check (`LIMINWALL_ALLOWED_HOSTS`), are unchanged.
- Clients that share an address (behind one NAT, or in one /64 for IPv6) still share one limit, as before.
- Remaining risk: the number of tracked clients is capped (10,000). Once the table is full, every client not yet tracked is counted against one shared entry. A successful login removes a client's entry, so a user without recent failures is normally not tracked. A client with many addresses (one IPv6 /48 holds 65,536 /64s) can fill the table and then lock the shared entry. Clients not yet tracked, the administrator included, may then be unable to log in or change the password. This lasts as long as the attack goes on (with no time limit), and after it stops, until the attacker's entries are forgotten (up to one hour). Meanwhile, each time the shared lockout ends, one person gets a single attempt, and that attempt locks the shared entry again even with the right password. The entries live only in memory, so restarting the server clears them if you cannot wait after the attack stops. The same holds when Liminwall is exposed directly.

SSE authentication uses the login cookie same-origin and the `Authorization: Bearer` header cross-origin. External clients should switch from the old URL-query authentication to header authentication. Keep the web UI and the backend on the same version, and reload any page that was already open after updating.

SSE holds a long-lived connection and keeps pushing events, so you **must disable buffering** in the reverse proxy. If you don't, the browser connects but receives no events (the activity stream appears stuck loading). Example Nginx configuration:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
}
```
