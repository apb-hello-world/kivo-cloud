# Kivo Cloud · private pilot

Single-owner storage for Kivo Preview 44 over Tailscale Serve. Only deploy behind the trusted Serve proxy on the private Unix socket. The service relies on the proxy's Tailscale-User-Login identity. Never expose the backend directly or use Funnel. All clients of that owner can access all vault namespaces. Each vault still requires the Kivo passphrase, pairing or recovery key. The service sees object names, sizes, pairing metadata and activity. Keep an independent backup.

On Linux with systemd, Python 3 and Tailscale HTTPS, check existing Serve configuration and spare disk space first. Place server.py at /opt/kivo-cloud/server.py, kivo-cloud.service in /etc/systemd/system and a single line KIVO_OWNER=your-login in /etc/kivo-cloud.env. Use the login shown by tailscale whois for your client.

```sh
systemctl daemon-reload
systemctl enable --now kivo-cloud
tailscale serve --bg --https=8443 unix:/run/kivo-cloud/cloud.sock
tailscale serve status
```

Test from an authorized client with `curl -f -H 'X-Kivo-Storage: 1' https://server.tailnet.ts.net:8443/v1/test/`. A new namespace returns an empty list. A request without the header must fail. An ordinary browser tab does not provide a web UI. Enter the URL without the trailing slash in Kivo's Sync settings.

The API lists objects with size and ETag. PUT requires If-None-Match * for new objects or the current If-Match for mutable replicas and headers. Only temporary pairing objects permit DELETE. Interrupted transfers and old generations remain on disk. The preview has an 8 GiB aggregate payload limit, a 20,000-row inventory limit and no garbage collector. Monitor disk usage and use SQLite online backup on /var/lib/kivo-cloud/vaults.db before maintenance. Under DynamicUser this path can resolve into /var/lib/private.

To stop this dedicated endpoint use `tailscale serve --https=8443 off` and `systemctl disable --now kivo-cloud`. Keep the database and owner configuration. No paid hosting, multi-tenant isolation or account administration is included.
