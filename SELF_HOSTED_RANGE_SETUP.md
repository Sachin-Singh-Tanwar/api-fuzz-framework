# Advanced: self-hosted range setup

This optional guide explains how to scan a vulnerable API that **you host yourself**. Four project-owned environments are already available in **Managed test environments** and need no setup. The hosted console never accepts an arbitrary third-party URL. Registration creates a pending target; scanning starts only after a one-time ownership proof is verified.

## 1. Start a range you control

Choose one curated range and run it on your own machine or server.

```bash
# VAmPI (OpenAPI 3 contract)
docker run -d --name vampi -p 5000:5000 erev0s/vampi

# OWASP Juice Shop (Swagger contract)
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
```

For OWASP crAPI, use the official `docker-compose.yml` from its source repository. The console catalog links the source and the published contract for each range.

Confirm the contract is reachable:

```bash
curl http://127.0.0.1:5000/openapi.json   # VAmPI
curl http://127.0.0.1:3000/swagger.json   # Juice Shop
```

## 2. Expose the range over HTTPS

The hosted console registers only HTTPS origins. Expose your local range on a hostname you control. Example with Cloudflare Tunnel:

```bash
cloudflared tunnel login
cloudflared tunnel create api-fuzz-range
cloudflared tunnel route dns api-fuzz-range vampi.yourdomain.com
cloudflared tunnel run --hostname vampi.yourdomain.com http://127.0.0.1:5000
```

The registration `base_url` is now `https://vampi.yourdomain.com`.

## 3. Register and copy the proof

1. Open https://api-fuzz-console.vercel.app.
2. Expand **Advanced**, then open **Target registry**. The self-host catalog is available there for advanced use.
3. In **Targets**, paste your HTTPS origin into `base_url`.
4. Choose `dns` as the proof method.
5. Keep the prefilled label, authorization note, and catalog selection.
6. Click **Register target**.
7. Copy the one-time proof value shown in the proof box. It is stored only as a digest and is not shown again.

## 4. Publish the ownership proof

Create a DNS TXT record:

```text
Name:  _api-fuzz.vampi.yourdomain.com
Value: <the copied proof value>
```

Wait for propagation and verify:

```bash
dig +short TXT _api-fuzz.vampi.yourdomain.com
```

**Well-known alternative:** choose `well-known` instead of `dns` and serve the exact proof value at `https://your-origin/.well-known/api-fuzz-ownership.txt` through a reverse proxy such as Caddy or nginx.

## 5. Verify and scan

1. Paste the same proof value into the console proof field and click **Verify proof**. The target becomes authorized with an expiry date.
2. Go to **Scan**, select your authorized target, choose a mode and budget, then click **Start authorized scan**.
3. In **Live evidence**, choose the run from the **Scan** selector. Only that scan's row and findings are shown.
4. The evidence dashboard at https://api-fuzz-evidence-dashboard.vercel.app refreshes automatically every 5 seconds and shows one scan at a time.

Scan only origins you own or are explicitly authorized to test. Public hosted instances are not targets.
