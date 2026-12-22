export default defineNuxtConfig({
  modules: ['@nuxt/ui'],
  ssr: false,
  compatibilityDate: '2026-12-01',
  telemetry: false,
  // Built straight into the Python package, which serves it.
  nitro: { output: { publicDir: '../aivault/web' } },
  css: ['~/assets/css/main.css'],
  app: { head: { title: 'AI Vault', htmlAttrs: { lang: 'en' }, link: [{ rel: 'icon', type: 'image/svg+xml', href: '/icon.svg' }] } },
  experimental: { appManifest: false },
  // The vault page must never call an outside server, so every icon ships with the build.
  icon: { provider: 'none', clientBundle: { scan: { globInclude: ['app/**/*.{vue,ts}'] }, sizeLimitKb: 256 } }
})
