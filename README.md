# qrumb

Tiny self-hosted dynamic QR codes, written in Rust.

The QR code points to your server, which redirects to any address you choose.
Change the destination without reprinting the code.

## Features

- Create, edit, disable and delete QR codes
- Links, contacts and texts are dynamic: change them without reprinting
- Wi-Fi codes (static: the network and password are in the image)
- Optional expiry date and adjustable error correction
- SVG QR codes, generated on demand
- Scan counter, with no IP logging or tracking
- Single admin account, created on first visit
- Optional two-factor authentication (TOTP), set up in the settings page

## Installation

You need Docker with Docker Compose.

1. Get the code and create your configuration:
   ```bash
   git clone https://github.com/hugonix-lab/qrumb.git
   cd qrumb
   cp .env.example .env
   mkdir data
   sudo chown 65532:65532 data   # the container runs as this user
   ```
2. Set `BASE_URL` in `.env`, pick a [deployment option](#deployment) in
   `docker-compose.yml`, then start:
   ```bash
   docker compose up -d
   ```
3. Open your `BASE_URL` address and create the admin account (password of at
   least 12 characters).

> **Do this right away:** until the account exists, anyone who can reach the
> address can create it.

Two-factor authentication is in the settings page (gear icon).

### Update

```bash
docker compose pull
docker compose up -d
```

The image is built for `linux/amd64`.

### Locked out

```bash
docker compose exec qrumb /qrumb admin create         # new username and password
docker compose exec qrumb /qrumb admin mfa --disable  # lost your phone
```

## QR code types

| Type | What a scan does | Editable after printing |
|---|---|---|
| Link | redirects to the address | yes |
| Contact | downloads a vCard | yes |
| Text | shows a page with the text | yes |
| Wi-Fi | joins the network | no |

Contacts and texts are public to anyone who has the code. A Wi-Fi password is
stored unencrypted in the database and can be read from the image.

## Configuration

| Variable | Description | Default |
|---|---|---|
| `BASE_URL` | Public address encoded in the QR codes | required |
| `DATABASE_PATH` | SQLite database file | `/data/qrumb.db` |
| `TRUSTED_PROXY` | Address or subnet (`172.18.0.0/16`) allowed to set `X-Forwarded-For` | none |
| `ALLOW_INSECURE_HTTP` | Allow login over plain HTTP | `false` |

Choose your domain before printing: it is part of every QR code.

## Deployment

Each option is a commented block in `docker-compose.yml`.

### Behind a reverse proxy (recommended)

The proxy handles HTTPS and no port is published. qrumb joins the proxy's
Docker network: uncomment the `networks` lines for Pangolin or Caddy.

- **Pangolin:** create a resource with the target `http://qrumb:8080`.
- **Caddy:** add `qr.example.com { reverse_proxy qrumb:8080 }` to your Caddyfile.

Set `BASE_URL=https://qr.example.com`, and `TRUSTED_PROXY` to the subnet shown
by `docker network inspect <network>`. Without it, all visitors share one login
rate limit.

### Published port

For local testing or a trusted LAN only. Uncomment the `ports` line, then set
`BASE_URL=http://<server-ip>:8080` and `ALLOW_INSECURE_HTTP=true`.

> **Warning:** traffic is not encrypted, including your password.
> Never expose this port to the Internet.

Open the admin pages at exactly the `BASE_URL` address: forms sent from any
other address are refused.

## Backup and restore

The database is in `./data`.

The backup holds your password hash and two-factor secret: keep it private.

Back up:

```bash
docker compose stop
docker compose cp -a qrumb:/data/. ./backup
docker compose start
```

Restore (on a new server, run `docker compose up --no-start` first):

```bash
docker compose stop
docker compose cp -a ./backup/. qrumb:/data
docker compose start
```

Keep the `-a`: without it, qrumb can no longer open the restored database.

## What qrumb doesn't do

No multiple users, no detailed analytics, no logos in QR codes.
This is intentional.

## License

[MIT](LICENSE)
