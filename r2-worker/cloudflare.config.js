import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.js" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "aimss-r2-storage",
    entrypoint,
    compatibilityDate: "2026-12-29",
    env: {
      MATERIAL_BUCKET: bindings.r2({ name: "aimss-dev" }),
      SUPABASE_URL: bindings.var("https://pgrjzsqylhchmelmwhkv.supabase.co"),
      SUPABASE_ANON_KEY: bindings.var("sb_publishable_iw8Pmvpylj0rGyl5Bs_19w_SEdfUdYh"),
      ALLOWED_ORIGINS: bindings.var("http://localhost:5000,http://127.0.0.1:5000"),
    },
  },
});
