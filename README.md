# T08 Passkey portfolio

Original T01 index.html plus private panel. Build: npm ci, bundle browser.mjs into dist/browser.js, copy to dist/browser.txt, bundle worker.mjs into dist/server/index.js with esbuild. DB uses server-side D1, no real personal data. Test notes are generated on first registration. Actual passkey verification uses SimpleWebAuthn. Origin and RP-ID are pinned to the deployed URL; for other hosting update origin in worker.mjs.
