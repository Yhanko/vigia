import { defineConfig } from "vite";
import { sentryVitePlugin } from "@sentry/vite-plugin";

export default defineConfig({
  build: {
    sourcemap: true,
    minify: true,
  },
  plugins: [
    sentryVitePlugin({
      url: process.env.VIGIA_URL,
      authToken: process.env.VIGIA_AUTH_TOKEN,
      org: process.env.VIGIA_ORG,
      project: process.env.VIGIA_PROJECT,
      telemetry: false,
      release: {
        name: "contract-web@1.0.0",
        inject: true,
        create: false,
        finalize: false,
      },
      sourcemaps: {
        assets: "./dist/**",
      },
    }),
  ],
});
