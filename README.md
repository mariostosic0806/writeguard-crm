# WriteGuard for CRM — Founding Rulepack v1.0

**B2B CRM Schema-Integrity & API Write-Governance Software**

- **Live Calculator & Dry-Run Diff Simulator:** https://writeguard-crm.pages.dev
- **2-Minute Technical Walkthrough Video:** https://writeguard-crm.pages.dev/demo
- **Direct Raw n8n v1+ Blueprint JSON:** https://raw.githubusercontent.com/mariostosic0806/writeguard-crm/main/bundle/prewrite-firewall-n8n-v1.0.json
- **32-Row Clay Staging-Eliminator Schema CSV:** https://raw.githubusercontent.com/mariostosic0806/writeguard-crm/main/bundle/clay-staging-eliminator-schema.csv

`WriteGuard for CRM` is a deterministic, zero-dependency pre-write governance rulepack for HubSpot CRM portals connected to Clay, n8n, webhooks, and remote MCP/AI integrations. It enforces source precedence, human-edit locks, monotonic lifecycle guards, sentinel placeholder rejection, idempotency, self-echo suppression, bulk-write velocity circuit breakers, and fail-closed dry-run diffs **before** any CRM `PATCH` mutates production records — eliminating legacy `clay_staging_*` shadow properties and metered staging-copy workflow credit bleed.

---

## Bundle Contents

| Path | Description |
| :--- | :--- |
| `bundle/firewall-engine.mjs` | Pure, zero-dependency, stateless ES module implementing `evaluateWriteBatch(batch, state, policy)` and exact integer `calculateHubSpotStagingBleedUsdc(...)` (`USDc` / `credits_hc`, zero floats). |
| `bundle/prewrite-firewall-n8n-v1.0.json` | Clean, importable **n8n v1+ workflow JSON** with canvas Sticky Notes, `POST /writeguard/evaluate` webhook trigger, embedded deterministic firewall Code node, fail-closed `Dry-Run vs Execute Gate`, sanitized HubSpot Contact `PATCH` stub (`{{ $json.allowed_patch }}`, placeholder OAuth credential only), **2-Node Fail-Closed Pre-Email Circuit Breaker**, and structured JSON diff responders. |
| `bundle/clay-staging-eliminator-schema.csv` | Complete **32-row** deterministic policy matrix covering standard Contact (`14`), Company (`10`), and Deal (`8`) CRM properties with precedence ranks (`1–5`), blank-fill flags, monotonic locks, sentinel blocks, and legacy `clay_staging_*` retirement actions. |
| `bundle/readonly-xray-audit-kit.md` | Self-serve **15-minute Read-Only CRM X-Ray Diagnostic Kit** (Mode A native CSV export, Mode B read-only Private App `curl` commands respecting `/crm/v3/objects/contacts/search` `propertiesWithHistory` API constraints, 10-point binary `PASS`/`EXPOSED` scorecard, exact piecewise integer credit-bleed math, and Dry-Run Diff report template). |
| `bundle/verify_firewall_logic.mjs` | Automated Node.js verification suite testing BOTH `firewall-engine.mjs` AND live `node:vm` execution of the embedded JS extracted from `prewrite-firewall-n8n-v1.0.json` across all **7 mandatory state-machine edge cases**. |

---

## 5-Minute Quickstart

### 1. Verify Deterministic Logic Locally (Node.js 18+, Zero Dependencies)
```bash
node bundle/verify_firewall_logic.mjs
```
Expected result: `100%` pass across core invariants, all 7 state-machine edge cases, live n8n embedded code execution, 32-row CSV schema validation, and exact integer credit-bleed test vectors.

### 2. Run the 15-Minute Read-Only Diagnostic First (Zero Write Permissions)
Open `bundle/readonly-xray-audit-kit.md` and run either:
- **Mode A (Native CSV Export):** Export 30-day Contact Property History + Property Schema CSVs directly from HubSpot UI (`0` API tokens).
- **Mode B (Read-Only Private App Token):** Run the provided `curl` commands using `.read` scopes only (`crm.objects.contacts.read`, `crm.objects.companies.read`, `crm.schemas.contacts.read`).

### 3. Measure Exact Monthly Shadow-Staging Credit Bleed (Integer `USDc`, Zero Floats)
```bash
node -e "import('./bundle/firewall-engine.mjs').then(m => console.log(JSON.stringify(m.calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 3000, actionsPerRecord: 3, freeCredits: 0, portals: 1, dupClayRows: 1000, dataCreditsPerRow: 3 }), null, 2)))"
```
Reference integer benchmarks (`freeCredits = 0`):
- `3,000` records × `3` actions (`1` portal) = **`27,000 USDc/mo`**
- `10,000` records × `3` actions (`1` portal) = **`70,000 USDc/mo`**
- `10` portals × `2,500` records × `3` actions = **`225,000 USDc/mo`**
- `1,000` duplicate Clay rows × `3` Data Credits = **`16,020 USDc/mo`**

### 4. Import the n8n Pre-Write Firewall Workflow (Fail-Closed Dry-Run Default)
1. In **n8n v1+**, open **Workflows -> Import from File** and select `bundle/prewrite-firewall-n8n-v1.0.json`.
2. Read the three canvas **Sticky Notes** for setup and circuit-breaker verification.
3. Attach your least-privilege HubSpot OAuth2 credential (`crm.objects.contacts.write`) to **Sanitized CRM Contact PATCH (HubSpot API v3)** — never embed static tokens in workflow JSON.
4. Send a test `POST` to `/writeguard/evaluate` with default `dry_run: true` to inspect the full `old -> new` diff, `allowed_patch_preview`, `deletedRecords`, and `warnings` before enabling `dry_run: false`.

### 5. Retire Legacy `clay_staging_*` Shadow Columns
Use `bundle/clay-staging-eliminator-schema.csv` (`WG-001` through `WG-032`) to align precedence ranks (`1–5`), disable metered HubSpot staging-copy workflows, and archive redundant `clay_staging_*` properties once Dry-Run Diff verification passes.

---

## Core Architectural Invariants

- **5-Tier Source Precedence:** `CRM_UI (1) > ERP_STRIPE (2) > CLAY_ENRICHMENT (3) > N8N_MCP_AGENT (4) > WEB_FORM (5)`
- **Partial Human-Edit Protection:** A manual edit on ANY single watched field (`phone`, `jobtitle`, `lifecyclestage`, `hs_lead_status`, `company`, `hubspot_owner_id`, etc.) locks that field and marks matching active rules `SKIPPED_MANUAL_EDIT` while still allowing safe blank-fills on untouched blank fields.
- **Monotonic Lifecycle Guard:** Enforces `subscriber < lead < marketingqualifiedlead < salesqualifiedlead < opportunity < customer < evangelist` and blocks automated regressions (`BLOCK_REGRESSION`).
- **Sentinel Placeholder Rejection:** Blocks `""`, `"null"`, `"N/A"`, `"None"`, `"Unknown"`, and `"-"` (`BLOCK_SENTINEL`).
- **Fail-Closed Pre-Email Gate:** `pre_email_gate_allow` is strictly `false` unless `dry_run === false` AND `(verdict === 'ALLOW' || verdict === 'ALLOW_FILL_BLANK')`, backed by a **2-Node Fail-Closed Circuit Breaker** in n8n.
- **Idempotency, Self-Echo, Stale-Event & Velocity Safety:** Suppresses `live_state === last_applied_state` self-echoes, deduplicates `webhook_id` / `batch_id` / `payload_sha256`, rejects out-of-order `event_ts_utc <= last_reverted_at_utc`, isolates missing/deleted CRM IDs in `deletedRecords`, and trips fail-closed when `max_writes_per_window` is exceeded.
- **Integer Minor-Unit Money & UTC ISO-8601 Time:** 100% integer `USDc` / `credits_hc` via `BigInt` (zero floats), strict UTC ISO-8601 timestamps, and zero runtime server disk writes.

---

*Legal Notice: **WriteGuard for CRM** is independent B2B CRM schema-integrity and API write-governance software. It is not affiliated with, endorsed by, or sponsored by HubSpot, Inc. or Clay Labs, Inc.*
