# WriteGuard for CRM — 15-Minute Read-Only CRM X-Ray Diagnostic Kit (v1.0)

> **Software Category:** Self-Serve B2B CRM Schema-Integrity & API Write-Governance Diagnostic Kit  
> **Safety Invariant:** **100% Read-Only.** Zero CRM write permissions, zero production mutations, zero server disk writes.  
> **Reporting Discipline:** Binary `PASS` / `EXPOSED` exposure checklist (`X / 10` surfaces) + exact integer minor-unit credit economics (`USDc`, zero floats) + UTC ISO-8601 audit timestamps.

---

## 1. Execution Modes (Choose Mode A or Mode B — 15 Minutes)

### Mode A — Zero-API / Zero-Token Native CSV Export (Fastest)
Use Mode A when evaluating a client or production CRM portal without generating any API credentials:

1. **Export 30-Day Contact Property History CSV:**
   - Navigate to **CRM -> Contacts -> Actions -> Export**.
   - Select **Include property history** for the watched governance fields:
     `phone`, `mobilephone`, `jobtitle`, `lifecyclestage`, `hs_lead_status`, `company`, `hubspot_owner_id`, `email`.
   - Export a sample of `500–2,000` recently updated contacts from the last `30` days (UTC window).
   - *(Tip: Email addresses can be omitted or SHA-256 hashed prior to internal review — zero PII is required.)*
2. **Export Contact & Company Property Schema CSV:**
   - Navigate to **Settings -> Properties -> Export all properties** (Contacts and Companies) to count legacy `clay_staging_*` / `*_staging` / `*_temp` shadow properties.
3. **Inspect Connected Apps & Staging Workflows (Read-Only):**
   - Check **Settings -> Integrations -> Connected Apps** and **Private Apps** for `.write` scopes.
   - Search **Automation -> Workflows** for `staging`, `clay`, or `copy` workflows enforcing manual blank-checks.

---

### Mode B — Read-Only Private App Token (`curl` Commands)
Use Mode B for scripted read-only diagnostics. Create a temporary 24-hour Private App containing **ONLY `.read` scopes** (`0` `.write` scopes):
- `crm.objects.contacts.read`
- `crm.objects.companies.read`
- `crm.schemas.contacts.read`

> **CRITICAL HUBSPOT API CONSTRAINT:**  
> `POST /crm/v3/objects/contacts/search` **does NOT support `propertiesWithHistory`**. Attempting to pass `propertiesWithHistory` to the `/search` endpoint omits historical `sourceType` arrays. You **MUST** query `GET /crm/v3/objects/contacts` (with reduced `limit=25` due to history payload expansion) OR `POST /crm/v3/objects/contacts/batch/read`.

Export your temporary read-only token in your local shell (never commit tokens to disk or git):

```bash
export HS_READONLY_TOKEN="REPLACE_WITH_TEMPORARY_READONLY_TOKEN"
```

#### Step B1: Read-Only Property History Sample (`GET /crm/v3/objects/contacts`)
```bash
curl -sS "https://api.hubapi.com/crm/v3/objects/contacts?limit=25&propertiesWithHistory=phone,mobilephone,jobtitle,lifecyclestage,hs_lead_status,company,hubspot_owner_id" \
  -H "Authorization: Bearer ${HS_READONLY_TOKEN}" \
  -H "Accept: application/json" > hs_contacts_history.json
```

#### Step B2: Read-Only Targeted Batch Read by Record IDs (`POST /crm/v3/objects/contacts/batch/read`)
Use this endpoint when auditing a specific list of recently enriched Contact IDs with full property history:
```bash
curl -sS -X POST "https://api.hubapi.com/crm/v3/objects/contacts/batch/read" \
  -H "Authorization: Bearer ${HS_READONLY_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "propertiesWithHistory": [
      "phone",
      "jobtitle",
      "lifecyclestage",
      "hs_lead_status",
      "company",
      "hubspot_owner_id"
    ],
    "inputs": [
      { "id": "REPLACE_CONTACT_ID_1" },
      { "id": "REPLACE_CONTACT_ID_2" }
    ]
  }' > hs_contacts_batch_history.json
```

#### Step B3: Read-Only Contact & Company Schema Dump (Shadow-Property Bloat Detector)
```bash
curl -sS "https://api.hubapi.com/crm/v3/properties/contacts" \
  -H "Authorization: Bearer ${HS_READONLY_TOKEN}" \
  -H "Accept: application/json" > hs_contact_schema.json

curl -sS "https://api.hubapi.com/crm/v3/properties/companies" \
  -H "Authorization: Bearer ${HS_READONLY_TOKEN}" \
  -H "Accept: application/json" > hs_company_schema.json
```

Revoke the temporary read-only token immediately after capturing the diagnostic JSONs.

---

## 2. The 10-Point Binary Exposure Scorecard (`PASS` / `EXPOSED`)

No synthetic `0–100` scores. Evaluate each surface strictly as binary **`PASS`** or **`EXPOSED`** and tally `X / 10` exposed surfaces.

| Check # | Exposure Surface | Exact Read-Only Evidence Checked | Binary `EXPOSED` Trigger Rule | Result (`PASS` / `EXPOSED`) |
| :---: | :--- | :--- | :--- | :---: |
| **`01`** | **Silent Human-Edit Overwrites (`CRM_UI` Clobber)** | Scan ordered `propertiesWithHistory` arrays (`sourceType` + UTC `timestamp`) for version `k` with `sourceType == "CRM_UI"` followed by newer version `k+1` with `sourceType IN ("INTEGRATION", "API", "WORKFLOW", "AI_AGENT")` and a different value on `phone`, `jobtitle`, `company`, `email`, or `hs_lead_status`. | `>= 1` human `CRM_UI` value overwritten by automated write in 30-day window. | `[ ]` |
| **`02`** | **`clay_staging_*` Shadow-Property Bloat** | Scan `hs_contact_schema.json` / `hs_company_schema.json` (or Properties CSV) for custom internal names matching `clay_*`, `*_staging`, `*_temp`, `*_enrich*`, `*_incoming`, or `n8n_*`. Count `P_shadow`. | `P_shadow >= 3` shadow properties maintained to work around blind CRM overwrites. | `[ ]` |
| **`03`** | **Workflow Action Credit-Bleed (`3 USDc/action` Trap)** | Count monthly enrollments `N_rec` on staging-copy workflows (`Check -> Copy clay_staging_* -> Clear clay_staging_*`) × actions per record `A_rec` (typically `3`). Compute exact integer `hs_bleed_portal_usdc` in Section 3. | `hs_bleed_portal_usdc >= 4,900 USDc/mo` OR portal upgrades primarily to pay for staging-copy workflow capacity. | `[ ]` |
| **`04`** | **Enrichment Re-Run Double-Bleed (Actions + Data Credits)** | Inspect Clay workspaces pushing into CRM for repeated Lookup + Update columns or re-enriched rows lacking pre-write SHA-256 change detection. Compute integer `clay_bleed_usdc` in Section 3. | `>= 10%` of monthly enrichment actions or data credits spent re-pushing unchanged or protected CRM records. | `[ ]` |
| **`05`** | **Blank / Sentinel Placeholder Clobber** | Scan `propertiesWithHistory` for non-empty version `k` replaced by `""`, `"null"`, `"N/A"`, `"None"`, `"Unknown"`, or `"-"` from `INTEGRATION`, `API`, or `WORKFLOW`. | `>= 1` verified non-empty field replaced by empty or sentinel placeholder string. | `[ ]` |
| **`06`** | **Monotonic Lifecycle Stage Regression** | Check `propertiesWithHistory` on `lifecyclestage` and `hs_lead_status` for backward stage moves (`customer -> lead`, `opportunity -> subscriber`, `salesqualifiedlead -> marketingqualifiedlead`) from automated sources. | `>= 1` late-stage record downgraded by an automated write. | `[ ]` |
| **`07`** | **Fail-Open Pre-Email Circuit Breaker (`hs_expiration_duration`)** | Inspect downstream workflows triggered by newly enriched CRM records. Verify an explicit **2-Node Fail-Closed `If/then` Gate** requires `verdict === "ALLOW" \|\| verdict === "ALLOW_FILL_BLANK"` and `pre_email_gate_allow === true` (preventing default fail-open timeout enrollment). | Any automated enrollment workflow lacks an explicit 2-node fail-closed gate on verified write status. | `[ ]` |
| **`08`** | **MCP (`mcp.hubspot.com`) & OAuth Write-Scope Over-Privilege** | Audit Connected Apps & Private Apps for AI agents, remote MCP servers, Clay, or n8n tokens holding direct `crm.objects.*.write` or `crm.schemas.*.write` scopes without source precedence or velocity caps. | `>= 1` automated integration holds direct production `.write` scopes without pre-write governance or bulk velocity caps. | `[ ]` |
| **`09`** | **Un-Keyed Webhook / Retry Duplication** | Audit webhook and n8n write paths for missing `webhook_id` / `payload_sha256` idempotency keys, missing self-echo suppression (`live_state === last_applied_state`), or missing out-of-order UTC timestamp rejection. | `>= 1` write path lacks idempotency keys or duplicates mutations on webhook retries. | `[ ]` |
| **`10`** | **Post-Hoc Recovery Blind Spot (`> 14d` & Irreversible Side Effects)** | Verify whether portal relies solely on native 14-day post-hoc CRM restore or post-write batch cleanup tools while automated downstream actions (notifications, owner assignment, billing syncs) trigger immediately after bad writes. | Downstream irreversible workflows fire `< 15` minutes after unvalidated automated CRM writes. | `[ ]` |

---

## 3. Exact Piecewise Integer Credit-Bleed Math (ZERO FLOATS)

All calculations strictly use **integer minor units (`USDc`)** and **integer hundredths-of-a-credit (`credits_hc`, where `1 credit = 100 hc`)**. Zero floating-point arithmetic is permitted.

### Verified Rate Sheet Inputs (Integer)
- **Additional HubSpot Credits:** `1 USDc` per credit (`1,000 USDc` per `1,000`-credit capacity pack), billed in `10`-credit pay-as-you-go increments.
- **HubSpot Workflow Action Tiers (per portal / month):**
  - **Tier 1 (`1` to `10,000` actions):** `300 hc/action` (`3 credits/action` = `3 USDc/action`)
  - **Tier 2 (`10,001` to `55,000` actions):** `200 hc/action` (`2 credits/action` = `2 USDc/action`)
  - **Tier 3 (`55,001` to `100,000` actions):** `50 hc/action` (`50 credits / 100 actions`)
  - **Tier 4 (`100,001+` actions):** `10 hc/action` (`10 credits / 100 actions`)
- **Clay Re-Enrichment Waste Inputs (Growth baseline):**
  - Data Credits: `5 USDc` per Data Credit
  - Actions: `51 USDc` per `100` Actions (`2` actions per wasted duplicate row: Lookup + Update)

### Exact Integer Piecewise Formula
```text
A_tot = N_rec * A_rec

t1_actions = min(A_tot, 10000)
t2_actions = min(max(A_tot - 10000, 0), 45000)
t3_actions = min(max(A_tot - 55000, 0), 45000)
t4_actions = max(A_tot - 100000, 0)

credits_hc = (t1_actions * 300) + (t2_actions * 200) + (t3_actions * 50) + (t4_actions * 10)
credits_used = (credits_hc + 99) // 100
billable_credits = max(credits_used - K_free, 0)

# Pay-as-you-go HubSpot staging bleed (1 USDc per credit, billed in 10-credit increments):
hs_bleed_portal_usdc = ((billable_credits + 9) // 10) * 10
hs_bleed_agency_usdc = hs_bleed_portal_usdc * N_portals

# Clay Re-Enrichment / Lookup Waste (integer USDc/mo):
clay_bleed_usdc = (R_dup * D_row * 5) + ((R_dup * 2 * 51 + 99) // 100)
```

### Reference Integer Verification Table (`K_free = 0`)

| Scenario | Inputs (`N_rec`, `A_rec`, `N_portals` / `R_dup`, `D_row`) | Total Actions | Exact Monthly Bleed (`USDc/mo`) |
| :--- | :--- | :---: | :---: |
| **Single Portal (Standard Staging)** | `recordsPerPortal=3000`, `actionsPerRecord=3`, `portals=1` | `9,000` | **`27,000 USDc/mo`** |
| **Mid-Market Portal (High Sync)** | `recordsPerPortal=10000`, `actionsPerRecord=3`, `portals=1` | `30,000` | **`70,000 USDc/mo`** |
| **Multi-Portal Agency (`10` Portals)** | `recordsPerPortal=2500`, `actionsPerRecord=3`, `portals=10` | `75,000` (`7,500`/portal) | **`225,000 USDc/mo`** |
| **Clay Duplicate Re-Enrichment Loop** | `dupClayRows=1000`, `dataCreditsPerRow=3` | `2,000` Clay Actions + `3,000` DC | **`16,020 USDc/mo`** |

### Run the Exact Integer Calculator Locally (Zero Dependencies, Node.js 18+)
```bash
node -e "import('./firewall-engine.mjs').then(m => console.log(JSON.stringify(m.calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 3000, actionsPerRecord: 3, freeCredits: 0, portals: 1, dupClayRows: 1000, dataCreditsPerRow: 3 }), null, 2)))"
```

---

## 4. 2-Node Fail-Closed Pre-Email Circuit Breaker Architecture

When downstream CRM sequences or automated notifications depend on newly enriched fields, **never rely on a single timeout branch** (`hs_expiration_duration` defaults to fail-open on expiry). Enforce two sequential checks (implemented verbatim in `prewrite-firewall-n8n-v1.0.json`):

1. **Circuit Breaker Node 1 (Explicit Verdict Assertion):**
   - Passes ONLY if `verdict === "ALLOW"` OR `verdict === "ALLOW_FILL_BLANK"`.
   - Blocks `PARTIAL_ALLOW`, `BLOCK_PROTECTED`, `BLOCK_REGRESSION`, `BLOCK_SENTINEL`, `BLOCK_STALE_EVENT`, `BLOCK_VELOCITY_CAP`, `SKIP_SELF_ECHO`, `SKIP_DELETED_RECORD`, or missing/undefined verdicts.
2. **Circuit Breaker Node 2 (Live Gate & HTTP 2xx Verification):**
   - Passes ONLY if `pre_email_gate_allow === true` AND `dry_run === false` AND CRM PATCH response `statusCode >= 200 && statusCode < 300`.
   - Any other state routes to **Circuit Breaker HALTED — Fail-Closed Hold**.

---

## 5. Dry-Run Write-Conflict Diff Report Template

Copy this markdown block to document your read-only dry-run evaluation before enabling `dry_run: false`:

```markdown
### WRITEGUARD FOR CRM — DRY-RUN WRITE-CONFLICT DIFF
- **Portal / Workspace Identifier:** [PORTAL_ALIAS_NO_PII]
- **Audit Mode:** Read-Only Dry-Run (`dry_run: true`, `0` production mutations executed)
- **Window Audited (UTC ISO-8601):** `YYYY-MM-DDT00:00:00Z` -> `YYYY-MM-DDT23:59:59Z`
- **Exposed Surfaces:** `[X] / 10` (`PASS` / `EXPOSED` scorecard attached)
- **Measured Monthly Shadow-Staging Bleed:** `[hs_bleed_portal_usdc] USDc/mo` (+ `[clay_bleed_usdc] USDc/mo` Clay re-run waste)
- **Active Source-Precedence Policy:** `CRM_UI (Rank 1) > ERP_STRIPE (Rank 2) > CLAY_ENRICHMENT (Rank 3) > N8N_MCP_AGENT (Rank 4) > WEB_FORM (Rank 5)`

| Record ID | Property | Current Live Value (Source / Rank) | Proposed Payload (Source / Rank) | Firewall Verdict | Pre-Email Gate (`dry_run: false`) | Governance Reason |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `cnt_94812` | `phone` | `+1-555-0192` (`CRM_UI` / 1) | `+1-555-0100` (`CLAY_ENRICHMENT` / 3) | **`BLOCK_PROTECTED`** | `false` | Human `CRM_UI` edit protected; `0` staging copy actions required |
| `cnt_94812` | `jobtitle` | `""` *(blank)* | `VP Revenue Operations` (`CLAY_ENRICHMENT` / 3) | **`ALLOW_FILL_BLANK`** | `true` *(if full row clean)* | Blank target; safe direct write without shadow column |
| `cnt_95104` | `lifecyclestage` | `opportunity` (`CRM_UI` / 1) | `lead` (`N8N_MCP_AGENT` / 4) | **`BLOCK_REGRESSION`** | `false` | Monotonic lifecycle guard blocked funnel downgrade |
| `cnt_95331` | `company` | `Acme Corp` (`ERP_STRIPE` / 2) | `N/A` (`N8N_MCP_AGENT` / 4) | **`BLOCK_SENTINEL`** | `false` | Rejected sentinel placeholder before CRM mutation |
| `cnt_99999` | `*` | *(HTTP 404 deleted)* | `phone: +1-555-0199` | **`SKIP_DELETED_RECORD`** | `false` | Reported in `deletedRecords`; rest of batch unaffected |
```

---

*Legal Notice: **WriteGuard for CRM** is independent B2B CRM schema-integrity and API write-governance software. It is not affiliated with, endorsed by, or sponsored by HubSpot, Inc. or Clay Labs, Inc.*
