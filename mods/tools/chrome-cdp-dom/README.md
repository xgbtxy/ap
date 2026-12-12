# `chrome-cdp-dom` Tool Mod (`category = "browser"`)

Agentifies headless browser inspection by stripping `computedStyle`, `boundingBox`, `backendNodeId`, `eventListeners`, and SVG/script bloat from raw Chrome DevTools Protocol (`CDP`) JSON trees while preserving interactive controls, validation alerts, and crash diagnostics.

## Verify

```bash
ap mod verify mods/tools/chrome-cdp-dom --json
```
