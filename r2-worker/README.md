# AIMSS Cloudflare R2 Storage Worker

Replaces Supabase Storage (`material` bucket) with Cloudflare R2 for fast, direct PDF streaming (HTTP `Range` requests) and single-request uploads without 2 MB chunking.

## Setup & Deploy (using `cf` CLI)

1. Install the Cloudflare CLI (requires Node.js 22.18+):
   ```powershell
   npm install --global cf
   cf auth login
   ```

2. Ensure your R2 bucket `material` exists (or create it):
   ```powershell
   cf r2 bucket create material
   ```

3. Deploy the Worker from `r2-worker/`:
   ```powershell
   cd r2-worker
   cf deploy
   ```

4. Copy the deployed Worker URL (e.g. `https://aimss-r2-storage.<your-subdomain>.workers.dev`) into `R2_WORKER_URL` inside `assets/js/drive.js` (and add your production site origin to `ALLOWED_ORIGINS` in `cloudflare.config.ts`).
