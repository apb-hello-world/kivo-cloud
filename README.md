# Kivo Cloud

Preview 48.0 is a self-hosted encrypted object store for Kivo Sync. It runs independently of Tailscale. A server operator creates accounts and issues one invitation per device. The browser still needs its own vault pairing or recovery step to decrypt content.

**Server preview only.** The Preview 47 browser supports the [legacy pilot](PILOT.md). It cannot yet enroll with this server. Keep the pilot and its database separate. Never point this service at a live pilot database.

## Quick start

Use a Linux machine with Docker Compose and a local disk for the SQLite volume. Run these commands in the checkout.

```sh
docker compose up --build -d --wait
curl -fsS http://127.0.0.1:18448/healthz
docker compose exec cloud python cloud.py create home --quota-mib 8192
docker compose exec cloud python cloud.py invite home desktop
```

The last command prints a one-time secret valid for 15 minutes. Deliver it privately to the device owner. Keep it out of URLs, shell history and logs. Device labels and account names accept 1–48 lowercase ASCII letters, numbers or hyphens. Each account can have several named vaults under one quota.

```sh
docker compose exec cloud python cloud.py devices home
docker compose exec cloud python cloud.py revoke home desktop
```

Revocation cancels an invitation or removes a device credential. It does not erase previously downloaded data or rotate the vault key. Issue a fresh invitation to enroll again. There is no public registration or password reset endpoint.

## Deployment

Compose binds to IPv4 loopback on the host. Override KIVO_PORT if needed. Use the same Compose project name across upgrades to keep the named volume. Back up the volume before upgrades using a consistent SQLite backup or a stopped service. Preserve the database and its WAL together. Never use down -v on a live instance.

For remote testing, use a trusted HTTPS reverse proxy on the host, with a dedicated hostname and a valid certificate. Keep the upstream private. Forward Authorization, X-Kivo-Storage, If-Match and If-None-Match. Preserve ETag, Content-Length and the exact body. Disable caching, response compression and chunked upstream uploads. Allow up to 129 MiB, enforce rate and connection limits, and exclude credentials from logs. A minimal Caddy example follows.

```caddyfile
sync.example.com {
    request_body {
        max_size 129MiB
    }
    reverse_proxy 127.0.0.1:18448
}
```

Use a private network for this preview. Review authentication, proxy limits, backup restoration and available disk space before wider deployment. Account limits cover payload bytes and 20,000 objects per account. Database overhead, interrupted generation copies and retained historical generations can consume additional disk space. There is no automatic cleanup of old vault generations yet.

## Client contract

Send X-Kivo-Storage with value 1 and Authorization with scheme Bearer on all requests except GET /healthz. Use HTTPS for all remote access. Do not follow redirects or forward a device credential to a different origin.

- POST /v1/session exchanges the invitation in the Authorization header for a JSON token field once. Store the resulting device credential in the operating system credential store. If the response is lost, revoke the device and reissue its invitation.
- GET /v1/session returns account, device, used and quota in bytes, and object count. Device credentials remain valid until revoked. Only digests are stored.
- GET /v1/{vault}/ lists immediate objects as arrays of name, byte count and ETag. A generation subdirectory has its own listing. Each credential grants access to all vaults belonging to its account.
- GET and HEAD retrieve objects and metadata. PUT creates with If-None-Match * or replaces a replica or vault header with its current If-Match ETag. DELETE is limited to temporary pairing requests and answers.
- Handle 401 by requesting enrollment, 412 by refreshing state and 507 by checking quota or object count. Retry temporary 503 errors with backoff.

The server can see account and device labels, object names, sizes, pairing metadata and access patterns. Kivo performs vault encryption on the client. This server does not validate ciphertext or hold vault decryption keys.

## Tests

Run `python test_cloud.py` with Python 3.10+ for a temporary local database and HTTP server. Use `python3 test_cloud.py --compose` only on a dedicated test deployment with the same Compose project and port. A successful run leaves two synthetic accounts with nine bytes of fixture data and no active credentials. Use an isolated test volume in case a test is interrupted.
