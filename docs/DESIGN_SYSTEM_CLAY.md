# SentinelOS Lite Dark Teal-Obsidian Clay Design System (`v1.5.1`)

> Tactile dark teal-obsidian claymorphism across all 7 desktop tabs (`Dashboard`, `Analytics & Usage`, `Processes`, `Zombie Monitor`, `File Integrity`, `Security Alerts`, `Audit & Lab`) and aligned Web SOC interface.

## Surface & Color Tokens

```yaml
colors:
  primary: "#38BDF8"
  on-primary: "#052030"
  primary-container: "#0EA5E9"
  secondary: "#34D399"
  tertiary: "#FBBF24"
  disk-accent: "#A855F7"
  error: "#F87171"
  background: "#0B161E"
  canvas: "#0E1D26"
  surface-well: "#091319"
  surface-card-top: "#162B38"
  surface-card-bottom: "#10202A"
  on-surface: "#E2E8F0"
  on-surface-strong: "#F8FAFC"
  on-surface-variant: "#94A3B8"
  outline: "#233F50"
  outline-light: "#2C4D62"
```

## Typography & Spacing

- **Display / KPIs / Card Titles:** `Wix Madefor Display` (offline fallback: `Cantarell`, `Noto Sans`, `Liberation Sans`)
- **UI Body / Navigation / Labels:** `Instrument Sans` (offline fallback: `Cantarell`, `Noto Sans`, `Liberation Sans`)
- **Numeric / PIDs / Serials / Hashes / MACs / UUIDs:** `Spline Sans Mono` with `fixedPitch=True` & `tabular-nums` (offline fallback: `Noto Sans Mono`, `Liberation Mono`)
- **Layout:** `236px` persistent left navigation sidebar with pure-Qt vector icons + persistent top KPI/action bar + `14px–20px` clay gutters and `18px–20px` raised card radii (`14px–16px` recessed `#091319` wells).
- **Button Geometry Standard:** `34px–36px` height on toolbar, header, segmented, and Lab grid pills; `26px` height on inline table action pills (`Kill`, `Kill / Reap (Sudo)`, `Re-baseline`, `Remove`); `28x28` circular `#IconActionBtn` pills on Security Alerts (`Evidence`, `Acknowledge`, `Resolve`).
