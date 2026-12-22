# Kivo Cloud

Preview 49.3 is a self-hosted encrypted object store for Kivo Sync. Each account has its own devices, quota and vaults. Use any trusted HTTPS endpoint. Keep the [legacy pilot](PILOT.md) and its database separate.

[Kivo Browser](https://github.com/apb-hello-world/kivo-browser) provides account creation, device pairing, two-factor authentication and server administration. This is preview software. Use separate test data and verify a restore before relying on backups.

## Install a fresh server

1. Use a new project directory on a Linux AMD64 or ARM64 Docker host. Keep the included Compose file, Dockerfile, Python files and Node helpers together. Use a local volume for SQLite. On Synology use a Container Manager project. On Unraid use a Compose project or Docker CLI. The host must support Compose builds or have the matching image loaded locally.
2. Build and start the project. The default is a loopback listener on port 18490. Use a different project name and a free KIVO_PORT if another installation exists. Never reuse a live volume in a test project.

```sh
docker build -t kivo-cloud:49.3 .
python3 install.py kivo49 --port 18490
curl -fsS -H 'X-Kivo-Storage: 1' http://127.0.0.1:18490/v1/setup
```

3. Expect Kivo Cloud 49.3 and setup ready. Point a trusted HTTPS reverse proxy on this host at 127.0.0.1 port 18490. Use a dedicated hostname or port with no path prefix. Preserve Authorization and X-Kivo-* headers. For a proxy in another container use a private Docker network and cloud port 8080. Tailscale is optional.
4. In your container file viewer open /data/cloud48.db.setup as the service user. The database filename is retained for compatibility. Alternatively use the command below in a private terminal. Keep the code out of logs, tickets and URLs. It expires after 30 minutes. Restarting the unclaimed container replaces it.

```sh
docker compose -p kivo49 exec -T cloud cat /data/cloud48.db.setup
```

5. In an unconnected Kivo profile choose **Settings → Sync → Set up a new server**. Check the HTTPS address, paste the code, create the owner and save the recovery key. A configured server redirects setup to sign-in. For a family member choose **Cloud devices → Invite someone**.
6. Keep the data volume across upgrades. Back up both the database and the separate MFA key. Avoid deleting the volume when stopping the service.

For a private multi-architecture image build use a BuildKit builder with a containerd image store. No registry is required.

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t kivo-cloud:49.3 --load .
docker compose -p kivo49 up -d --no-build --wait
```

## Security and health in Preview 48.9

Upgrading adds tables in place. Signed-in clients can see the last 50 security events for their own account. Device platforms are self-reported. Last activity is sampled at five-minute intervals. Sign-out removes server access and leaves local files intact.

Run `docker compose exec -T cloud python cloud.py snapshot` to replace the single local SQLite snapshot after integrity and foreign key checks pass. The snapshot lives beside the database with a `.snapshot` suffix. Server administration shows its last verification time and flags missing copies, failed attempts and copies older than seven days. This command is manual. Schedule it separately if needed. Keep protected off-host database copies and back up the MFA key separately. A snapshot alone cannot restore authenticator access.

## Preview 49.3 maintenance checks

Set an optional KIVO_SERVER_NAME in the Compose project .env file, for example `KIVO_SERVER_NAME="Home Cloud"`. Use a printable name of at most 48 characters. Recreate the cloud service to apply it. Authenticated clients still display the host and port. The name is a label, never an authentication check.

In Server administration, open Server maintenance. The checks flag free space below the larger of 1 GiB or twice the logical database size, worker silence over two minutes, a queued, running or failed backup, and missing or older-than-15-minute verified copies. A healthy schedule can still need a fresh pre-upgrade copy. Use Back up now and Refresh, then reopen maintenance. Separately check disk space for container images, the target release and recovery keys. Only the owner can approve a staged patch in Kivo. The server and worker have no access to the Docker socket.

## Server backups and disaster recovery

The Compose backup worker runs without network access and polls every 20 seconds. In Kivo, open Settings → Sync → Server administration. The owner can request a backup or change the schedule with password confirmation and any configured second factor. Refresh for the result. Defaults are daily and seven copies. Manual, six-hour, twelve-hour and weekly schedules are available. Failed scheduled jobs retry after an hour. A manual request can run one minute after success. Reducing retention takes effect after the next verified backup. A missing worker, failed job or overdue copy warrants investigation.

The database stays on local disk. Each .kcb contains the database and authenticator encryption key, encrypted together using a separate server backup key. The worker checks SQLite integrity, foreign keys and enrolled authenticators on a decrypted copy before retiring older archives from the same key. Allow space for a temporary database on the data disk and an extra archive at the destination. This version supports databases below 60 GiB.

**After the first backup, save /data/cloud48.db.backup-key privately outside the server and separate from the archives.** Use a protected password manager or offline secret store. This is different from a user's vault recovery key. Never post it in chat. To read it locally in a private terminal without logging it, run

```sh
docker compose -p kivo49 exec -T cloud cat /data/cloud48.db.backup-key
```

The default cloud-backups volume is on the same host. Losing the host can lose both volumes. To use a NAS, mount a dedicated share on the Docker host first, grant UID 10001 exclusive write access, and set KIVO_BACKUP_DEST to its absolute path in the project .env file. Check the mount before starting Docker and on every boot. The share must support atomic renames and filesystem sync. Recreate the backups service, trigger a backup and verify it on the share. Old archives stay at their previous location. Keep an independent offline copy. Never put the key on the archive share.

### Restore drill

1. Isolate the replacement host from clients. Obtain the matching 49.3 image, a selected archive and the saved server backup key. In a private directory put those last two files in input/ as server.kcb and server.key. Create a fresh output/ directory. Give container UID 10001 read access to input and write access to output. Allow room for the full database. On Linux with Docker, run

```sh
docker run --rm --network none --read-only -v "$PWD/input:/input:ro" -v "$PWD/output:/output" -e KIVO_VERIFY_DIR=/output kivo-cloud:49.3 python backups.py verify /input/server.kcb --key /input/server.key
docker run --rm --network none --read-only -v "$PWD/input:/input:ro" -v "$PWD/output:/output" kivo-cloud:49.3 python backups.py restore /input/server.kcb --key /input/server.key --into /output/recovered
```

2. Check account, authenticator and object counts. Restore refuses an existing destination. Start a separate Compose project with both cloud-data mounts replaced by the absolute recovered directory at /data. Choose a free loopback port and a separate backup location. Never mount the existing server data in the drill. Test with an isolated client profile and check sign-in, authenticator codes, files and vault contents.
3. Recovery returns accounts and password state to the archive date. Review subsequent password, device and role changes before exposing a recovered server. Old sessions, device credentials, invitations and two-factor recovery codes are removed. Reinvite device-only accounts through the operator tools, sign in again on account-based devices and regenerate recovery codes. Keep an accessible authenticator for the owner. Scheduled backups start disabled after recovery. Re-enable them and store the newly generated backup key separately. Keep the original key for older archives.
4. Only after validation should you stop writes to the previous instance and switch the endpoint. Retain the previous volume for rollback. Never allow both instances to accept writes on the same endpoint.

## Accounts in Preview 48.6

For older clients without the setup wizard, use HTTPS. On a new empty server run `docker compose exec cloud python cloud.py bootstrap` privately. Paste the returned one-time secret after `https://your-server/invite#token=` in Settings → Sync → Enter invitation. Set up the owner within 30 minutes. Never include a secret in a request path or query.

To link an existing vault instead, run `docker compose exec cloud python cloud.py claim-owner home desktop` with the actual account and an enrolled manager label. This reserves owner registration for that credential for 24 hours. In that profile, open Settings → Sync → Cloud devices → Set up server owner. Confirm the vault and keep its original recovery key. The first successful claim removes this setup permission. Sign in on other devices to use the account role. Existing device tokens alone never inherit server administration.

Owners can invite independent accounts from Cloud devices. The default allocation is 8192 MiB. An invitation lasts 24 hours and works once. The server command `signup` issues a member invitation for private setup. The HTTP landing page only gives instructions. No downloads are published here.

Back up the SQLite volume including the OPAQUE server setup and identity records. Vault archives alone do not restore logins. The service uses Node 22 for @serenity-kit/opaque 1.1.0 (MIT, license in opaque.cjs). Source is the published npm cjs/index.js with a license header and whitespace normalization. The client uses the matching ESM build. Upgrade both together after compatibility testing. Use a private network.

## Two-factor authentication in Preview 48.8

Use matching desktop and server versions. Enrollment requires an account password and a valid authenticator code. It signs out other devices and cancels outstanding device invitations. Enrolled accounts use account sign-in for new devices. Existing vault recovery and account password reset remain separate from the second factor.

The server uses PyOTP and cryptography (see Dockerfile for versions). Keep host time synchronized. A fresh server creates a Fernet key alongside the database at `/data/cloud48.db.mfa-key`. For separately managed key storage, mount a Fernet key file readable by UID 10001 and set `KIVO_MFA_KEY_FILE` before initialization. To move an existing installation to a secret mount, copy the existing key privately. Never generate a replacement for an enrolled database.

Back up the key separately from the database. Restore both together. SQLite backups contain encrypted authenticator seeds and one-way recovery code verifiers. Restoring old backups can reactivate previously used codes and sessions. Revoke affected sessions and regenerate codes after a rollback. Keep authentication request bodies out of logs.

With the Dockerfile dependencies available, run `python test_factors.py` and `python test_cloud.py` in a development checkout. Both use temporary databases.

## Legacy device-only provisioning

Use a Linux machine with Docker Compose and a local disk for the SQLite volume. Run these commands in the checkout.

```sh
docker compose up --build -d --wait
curl -fsS http://127.0.0.1:18490/healthz
docker compose exec cloud python cloud.py create home --quota-mib 8192
docker compose exec cloud python cloud.py invite home desktop
```

The last command prints a one-time secret valid for 15 minutes. Deliver it privately to the device owner. Keep it out of URLs, shell history and logs. Device labels and account names accept 1–48 lowercase ASCII letters, numbers or hyphens. Each account can have several named vaults under one quota.

```sh
docker compose exec cloud python cloud.py devices home
docker compose exec cloud python cloud.py revoke home desktop
```

Revocation cancels an invitation or removes a device credential. It does not erase previously downloaded data or rotate the vault key. Issue a fresh invitation to enroll again. There is no public registration or password reset endpoint.

## Manage devices from Kivo

After the first device enrolls, explicitly authorize it on the server.

```sh
docker compose exec cloud python cloud.py grant home desktop
docker compose exec cloud python cloud.py ungrant home desktop
```

Run the second command only to remove management rights. Rights belong to that enrollment and expire on revocation. Reusing a name never restores them. Each family member should have a separate account.

In Preview 48.4, open Settings → Sync → Cloud devices. Managers can invite ordinary devices, cancel invitations and revoke ordinary devices within this account. Only the server operator can grant or remove manager rights. Invitations give storage access across the account. Vault keys still require separate pairing or unlock.

Clients use GET /v1/devices for usage and management status. Managers also receive a device list and can POST /v1/devices/{name} for an invitation or DELETE the same resource with the quoted revision in If-Match. Refresh after a stale revision. Never log invitation responses.

## Deployment

Compose binds to IPv4 loopback on the host. Override KIVO_PORT if needed. Use the same Compose project name across upgrades to keep the named volume. Back up the volume before upgrades using a consistent SQLite backup or a stopped service. Preserve the database and its WAL together. Never use down -v on a live instance.

For remote testing, use a trusted HTTPS reverse proxy on the host, with a dedicated hostname and a valid certificate. Keep the upstream private. Forward Authorization, X-Kivo-Storage, If-Match and If-None-Match. Preserve ETag, Content-Length and the exact body. Disable caching, response compression and chunked upstream uploads. Allow up to 129 MiB, enforce rate and connection limits, and exclude credentials from logs. A minimal Caddy example follows.

```caddyfile
sync.example.com {
    request_body {
        max_size 129MiB
    }
    reverse_proxy 127.0.0.1:18490
}
```

Use a private network for this preview. Review authentication, proxy limits, backup restoration and available disk space before wider deployment. Account limits cover payload bytes and 20,000 objects per account. Database overhead, interrupted generation copies and retained historical generations can consume additional disk space. There is no automatic cleanup of old vault generations yet.

## Client contract

Send X-Kivo-Storage with value 1 and Authorization with scheme Bearer for storage operations. Use HTTPS for all remote access. Do not follow redirects or forward a device credential to a different origin.

- POST /v1/session exchanges the invitation in the Authorization header for a JSON token field once. Store the resulting device credential in the operating system credential store. If the response is lost, revoke the device and reissue its invitation.
- GET /v1/session returns account, device, used and quota in bytes, and object count. Device credentials remain valid until revoked. Only digests are stored.
- GET /v1/{vault}/ lists immediate objects as arrays of name, byte count and ETag. A generation subdirectory has its own listing. Each credential grants access to all vaults belonging to its account.
- GET and HEAD retrieve objects and metadata. PUT creates with If-None-Match * or replaces a replica or vault header with its current If-Match ETag. DELETE is limited to temporary pairing requests and answers.
- Handle 401 by requesting enrollment, 412 by refreshing state and 507 by checking quota or object count. Retry temporary 503 errors with backoff.

The server can see account and device labels, object names, sizes, pairing metadata and access patterns. Kivo performs vault encryption on the client. This server does not validate ciphertext or hold vault decryption keys.

## Tests

Run `python test_cloud.py` with Node 22+ and Python 3.10+ for a temporary local database and HTTP server. Use `python3 test_cloud.py --compose` only on a dedicated test deployment with the same Compose project and port. A successful run leaves two synthetic accounts with nine bytes of fixture data and no active credentials. Use an isolated test volume in case a test is interrupted.


## Stage a guided patch on a Linux host

Use a private Compose directory writable only by the operator. The host account needs Docker access, Python 3 and OpenSSL. Keep update_runner.py beside compose.yaml on the host. Set COMPOSE_PROJECT_NAME and KIVO_IMAGE explicitly in .env to the existing project name and running tag. Keep the loopback binding, volume names and backup mount unchanged. Use the 49.3 guided baseline for both services and enable verified backups before offering a patch.

1. Load both trusted images locally. Keep the base for rollback. Record each platform's exact image ID with `docker image inspect --format '{{.Id}}' TAG`. Use a separate signed manifest per platform and project.
2. On the release workstation prepare release.json with the following fields. Replace the sample IDs with the full sha256 IDs. Only protocol 1 patches without migrations are eligible.

```json
{"project":"example","protocol":1,"migration":"none","from":"49.3","version":"49.3.1","base":"kivo-cloud:49.3-guided","baseId":"sha256:...","candidate":"kivo-cloud:49.3.1","candidateId":"sha256:...","notes":"Health endpoint improvements."}
```

3. Pin the trusted public key independently as release.pub on the host. Sign the exact JSON bytes on the workstation with `openssl dgst -sha256 -sign PRIVATE_KEY -out release.sig release.json` or an equivalent signer. Transfer only the manifest and signature. Keep the private key off the server.
4. Run `python3 update_runner.py offer` from the project directory. Schedule `/usr/bin/python3 /absolute/project/update_runner.py poll` once per minute under the operator account and capture its output in a private log. The runner uses local images only. Leave the manifest, tags and project files in place through the entire operation.
5. In Kivo open Server administration, then Server maintenance and Review update. Confirm as owner. The runner waits for a new verified backup, replaces both services and checks image IDs, setup status and backup worker readiness. Check the installed version and backup status afterward.

A failed switch reactivates the base images without reverting the database. If interrupted, keep .transition and the original release files in place for the next poll. If recovery stalls, inspect the runner log and Compose status before intervening. To exercise rollback on an isolated test project, pause scheduled polling and substitute `python3 update_runner.py drill` for each poll after approval until it reports verified rollback. This deliberately fails readiness after switching. Resume scheduled polling afterward.


## Discover signed images in 49.3

Keep release.pub pinned independently on the operator host. Use a dedicated private project directory with Python 3.11+, OpenSSL, Docker Compose and a configured owner with working backups. The Linux host reads public GitHub Releases directly over HTTPS. No GitHub credentials, Windows helper or Docker socket in the application containers are needed. Drafts remain invisible. The installed image must stay locally available for rollback.

Choose the channel before registering an offer. The default is stable. For preview releases, put the word preview in a file called channel beside update_runner.py. Stable uses regular cloud-vX.Y.Z releases. Preview uses GitHub prereleases tagged cloud-vX.Y.Z-preview. Drafts are ignored. Never change the channel, active files or trust key mid-update.

### Operator on Linux

Schedule `python3 /absolute/project/update_runner.py discover` hourly. Run `python3 /absolute/project/update_runner.py watch` under a supervisor, or run `python3 /absolute/project/update_runner.py cycle` every minute via cron for roughly ten-second approval checks. Choose only one polling method. Check logs on failure. The runner accepts the earliest newer compatible release whose signed source matches the running version. It verifies the archive, loads it locally and checks the resulting image identity before offering it. Kivo still requires explicit owner approval.

### Release assets

Each signed manifest targets one platform and source image. For a general release set project to `*` instead of a specific Compose project name. Use separate signing keys for private drills. Pin the release public key separately before enabling discovery. In addition to the signed fields above, include channel, platform (linux-amd64 or linux-arm64), archive (cloud-X.Y.Z.tar.gz), bytes (compressed length) and sha256 (lowercase compressed file digest). Set from to the exact prior version, including its patch if present. Set candidate to kivo-cloud:X.Y.Z and candidateId to the image ID expected on the target Docker storage backend. Export a single tagged image and gzip the archive. Upload release.json, release.sig and the matching archive together. Keep signing keys private. Never include server volumes, setup files or credentials. Use only compatible releases without migrations.

A metadata-only test tag is ignored. Invalid signatures, mismatched archives and conflicting image identities fail closed. The operator owns disk management for retained images and cached archives. Preserve the current release, rollback image and all files involved in an active transition.
