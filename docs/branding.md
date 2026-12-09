# Depveridian Branding and Naming Verification

**Tagline:** Trust your dependencies. Verify before you install.

## 1. Canonical Brand and Technical Identifiers

| Surface | Canonical Value |
|---|---|
| Product name | `Depveridian` |
| GitHub repository | `jeromeprince777/depveridian` |
| Python distribution (PyPI) | `depveridian` |
| Python import module | `depveridian` |
| CLI command | `depveridian` |
| Configuration file | `depveridian.yaml` |
| Environment variable prefix | `DEPVERIDIAN_` |
| Docker image | `depveridian` |
| GitHub Action | `depveridian` |
| Initial release title | `Depveridian v0.1.0` |
| Initial Git tag | `v0.1.0` |

## 2. Exact-Name Availability Verification

Verified on **2026-12-08**:

| Registry / Channel | Query | Observed Result | Status |
|---|---|---|---|
| GitHub | `gh search repos "depveridian"` | Only `jeromeprince777/depveridian` returned | Available / Owned |
| PyPI | `GET https://pypi.org/pypi/depveridian/json` | HTTP `404 Not Found` | Available |
| npm | `GET https://registry.npmjs.org/depveridian` | HTTP `404 Not Found` | Available |
| Public web search | Exact query `"depveridian"` | No existing software product, package, or entity found; unrelated results only for `"Veridian"` | Clear |

> [!NOTE]
> Automated CLI checks cannot query official government trademark portals (such as USPTO TSDR or EUIPO eSearch) directly without interactive web/legal search. Public search engine checks returned zero conflicts for the exact coined compound `Depveridian`. Maintainers should perform a final trademark clearance check before any commercial registration.

## 3. Migration Record (PackageGuard -> Depveridian)

- **Working name:** `PackageGuard`
- **Target identity:** `Depveridian` (`depveridian`)
- **Repository state at migration:** `https://github.com/jeromeprince777/depveridian` was initialized as a fresh, empty repository directly under the `depveridian` name with no pre-existing `PackageGuard` commits, branches, tags, issues, pull requests, or releases to migrate or rewrite.
- **Local workspace:** `Depveridian` initialized on `main` tracking `origin/main` with `LICENSE` (MIT) and `.gitignore`, followed by this branding and architecture PR.

## 4. Visual Identity Direction

- **Palette:**
  - Deep Forest Green: `#0F2E22` / `#143D2B`
  - Dark Graphite: `#0D1117` / `#161B22`
  - Emerald Accent: `#10B981` / `#34D399`
  - High-contrast neutral surface text for light and dark GitHub themes
- **Symbolism:** Minimal geometric package cube combined with a verification shield/check geometry.
- **Asset hygiene:** All SVGs must be self-contained, static or lightweight SMIL-animated, and free of external scripts, network fetches, or tracking elements.
