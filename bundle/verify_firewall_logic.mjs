/**
 * WriteGuard for CRM — Automated Verification Suite (v1.0.0)
 *
 * Tests BOTH:
 *   1. Direct ES module exports from `./firewall-engine.mjs`
 *   2. Extracted & live-executed embedded JS from `./prewrite-firewall-n8n-v1.0.json` (in node:vm sandbox)
 *   3. Structural integrity of `./clay-staging-eliminator-schema.csv`, `./readonly-xray-audit-kit.md`,
 *      and Polar.sh AUP / HubSpot Trademark compliance invariants.
 *
 * Covers ALL 7 mandatory state-machine edge cases + exact integer piecewise credit-bleed vectors.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_SOURCE_PRECEDENCE,
  LIFECYCLE_STAGE_ORDER,
  calculateHubSpotStagingBleedUsdc,
  computePayloadSha256,
  createInitialState,
  evaluateWriteBatch,
  sha256Hex,
} from './firewall-engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const N8N_WORKFLOW_PATH = path.join(__dirname, 'prewrite-firewall-n8n-v1.0.json');
const CSV_SCHEMA_PATH = path.join(__dirname, 'clay-staging-eliminator-schema.csv');
const XRAY_KIT_PATH = path.join(__dirname, 'readonly-xray-audit-kit.md');
const ENGINE_PATH = path.join(__dirname, 'firewall-engine.mjs');

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// Helper: Load and execute the EXACT embedded jsCode from prewrite-firewall-n8n-v1.0.json
// inside a strict node:vm sandbox (no `require`, no `fs`, matching n8n Cloud sandbox constraints).
function loadN8nWorkflow() {
  const raw = fs.readFileSync(N8N_WORKFLOW_PATH, 'utf8');
  return JSON.parse(raw);
}

function runN8nCodeNode(payload, workflowStaticData = {}) {
  const wf = loadN8nWorkflow();
  const codeNode = wf.nodes.find((n) => n.type === 'n8n-nodes-base.code');
  assert.ok(codeNode && typeof codeNode.parameters?.jsCode === 'string', 'n8n Code node jsCode must exist');

  const wrappedSource = `(function() {\n${codeNode.parameters.jsCode}\n})()`;
  const sandbox = {
    $input: {
      all: () => [{ json: { body: payload } }],
    },
    $getWorkflowStaticData: (scope) => {
      assert.equal(scope, 'global');
      return workflowStaticData;
    },
    console,
    Date,
    Math,
    JSON,
    Object,
    Array,
    Set,
    Map,
    String,
    Number,
    Boolean,
    BigInt,
    RegExp,
    Error,
    RangeError,
    TypeError,
    Uint8Array,
    Uint32Array,
    DataView,
    ArrayBuffer,
  };
  const context = vm.createContext(sandbox);
  const items = vm.runInContext(wrappedSource, context, { filename: 'n8n-embedded-firewall.js', timeout: 5000 });
  assert.ok(Array.isArray(items) && items.length >= 1, 'n8n Code node must return non-empty item array');
  // JSON round-trip proves 100% JSON serializability (zero BigInt / function leakage) and normalizes VM realm prototypes
  return JSON.parse(JSON.stringify(items));
}

// ============================================================================
// SECTION A: Core Determinism, Pure-JS SHA-256 Parity, Dry-Run & Fail-Closed Gates
// ============================================================================

test('CORE-01: Pure-JS SHA-256 matches Node node:crypto bit-for-bit', () => {
  const vectors = [
    '',
    'abc',
    'WriteGuard for CRM — Deterministic Pre-Write Firewall v1.0',
    'Unicode test: €£¥🚀 — CRM_UI > ERP_STRIPE > CLAY_ENRICHMENT',
    JSON.stringify({ z: 1, a: [true, false, null, 'hello'] }),
  ];
  for (const v of vectors) {
    const expected = crypto.createHash('sha256').update(v, 'utf8').digest('hex');
    const actual = sha256Hex(v);
    assert.equal(actual, expected, `SHA-256 mismatch for input: ${v}`);
  }
  // Canonical key order invariance
  const h1 = computePayloadSha256({ b: 2, a: { d: 4, c: 3 } });
  const h2 = computePayloadSha256({ a: { c: 3, d: 4 }, b: 2 });
  assert.equal(h1, h2, 'Canonical payload_sha256 must be invariant to object key ordering');
});

test('CORE-02: Default dry_run=true produces diff & warnings, mutates ZERO state, keeps pre_email_gate_allow=false', () => {
  const initialState = createInitialState();
  const batch = {
    webhook_id: 'wh_dry_001',
    event_ts_utc: '2026-12-05T10:00:00Z',
    source: 'CLAY_ENRICHMENT',
    records: [
      {
        record_id: 'cnt_94812',
        live_fields: { phone: '+1-555-0192', jobtitle: '' },
        live_sources: { phone: 'CRM_UI' },
        proposed_fields: { phone: '+1-555-0100', jobtitle: 'VP Revenue Operations' },
      },
    ],
  };

  const res = evaluateWriteBatch(batch, initialState);
  assert.equal(res.dry_run, true);
  assert.equal(res.executed, false);
  assert.equal(res.batch_verdict, 'DRY_RUN_PREVIEW');
  assert.equal(res.pre_email_gate_allow, false);
  assert.ok(res.warnings.includes('DRY_RUN_ACTIVE_NO_MUTATION'));
  assert.equal(res.records[0].allowed_patch.jobtitle, 'VP Revenue Operations');
  assert.equal(res.records[0].allowed_patch.phone, undefined);
  assert.equal(res.records[0].pre_email_gate_allow, false);
  assert.deepEqual(res.next_state, initialState, 'Dry-run must never mutate next_state');
});

test('CORE-03: Monotonic lifecycle stage guard blocks regressions & permits valid forward progress', () => {
  const state = createInitialState();
  // Verify exact canonical order exported
  assert.deepEqual(Object.keys(LIFECYCLE_STAGE_ORDER), [
    'subscriber',
    'lead',
    'marketingqualifiedlead',
    'salesqualifiedlead',
    'opportunity',
    'customer',
    'evangelist',
  ]);

  const regressionBatch = {
    dry_run: false,
    webhook_id: 'wh_lc_reg_1',
    event_ts_utc: '2026-12-05T10:05:00Z',
    source: 'N8N_MCP_AGENT',
    records: [
      {
        record_id: 'cnt_lc_1',
        live_fields: { lifecyclestage: 'opportunity' },
        live_sources: { lifecyclestage: 'CRM_UI' },
        proposed_fields: { lifecyclestage: 'lead' },
      },
      {
        record_id: 'cnt_lc_2',
        live_fields: { lifecyclestage: 'customer' },
        live_sources: { lifecyclestage: 'ERP_STRIPE' },
        proposed_fields: { lifecyclestage: 'marketingqualifiedlead' },
      },
    ],
  };
  const regRes = evaluateWriteBatch(regressionBatch, state);
  assert.equal(regRes.records[0].verdict, 'BLOCK_REGRESSION');
  assert.equal(regRes.records[0].pre_email_gate_allow, false);
  assert.deepEqual(regRes.records[0].allowed_patch, {});
  assert.equal(regRes.records[1].verdict, 'BLOCK_REGRESSION');
  assert.equal(regRes.records[1].pre_email_gate_allow, false);

  // Forward upgrade by higher-authority source (ERP_STRIPE rank 2 > CLAY_ENRICHMENT rank 3)
  const forwardBatch = {
    dry_run: false,
    webhook_id: 'wh_lc_fwd_2',
    event_ts_utc: '2026-12-05T10:06:00Z',
    source: 'ERP_STRIPE',
    records: [
      {
        record_id: 'cnt_lc_3',
        live_fields: { lifecyclestage: 'lead' },
        live_sources: { lifecyclestage: 'CLAY_ENRICHMENT' },
        proposed_fields: { lifecyclestage: 'customer' },
      },
    ],
  };
  const fwdRes = evaluateWriteBatch(forwardBatch, regRes.next_state);
  assert.equal(fwdRes.records[0].verdict, 'ALLOW');
  assert.equal(fwdRes.records[0].pre_email_gate_allow, true);
  assert.equal(fwdRes.records[0].allowed_patch.lifecyclestage, 'customer');
});

test('CORE-04: Non-UTC and impossible calendar timestamps are rejected fail-closed', () => {
  for (const badTs of ['2026-12-05T12:00:00+02:00', '2026-02-30T12:00:00Z', 'not-a-timestamp']) {
    const res = evaluateWriteBatch(
      {
        dry_run: false,
        webhook_id: `wh_bad_ts_${badTs}`,
        event_ts_utc: badTs,
        source: 'CLAY_ENRICHMENT',
        records: [{ record_id: 'cnt_1', live_fields: {}, proposed_fields: { jobtitle: 'CTO' } }],
      },
      createInitialState(),
    );
    assert.equal(res.batch_verdict, 'BLOCK_INVALID_TIMESTAMP', `Expected reject for ${badTs}`);
    assert.equal(res.pre_email_gate_allow, false);
    assert.equal(res.allowed_writes_count, 0);
    assert.ok(res.warnings.includes('INVALID_OR_NON_UTC_TIMESTAMP'));
  }
});

// ============================================================================
// SECTION B: ALL 7 MANDATORY STATE-MACHINE EDGE CASES (firewall-engine.mjs)
// ============================================================================

test('EDGE-1 (Engine): Self-echo (live_state === last_applied_state) & duplicate webhook_id / payload_sha256 idempotency', () => {
  const s0 = createInitialState();

  // Initial live write
  const run1 = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_idemp_001',
      event_ts_utc: '2026-12-05T11:00:00Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_echo_1',
          live_fields: { jobtitle: '' },
          proposed_fields: { jobtitle: 'VP RevOps' },
        },
      ],
    },
    s0,
  );
  assert.equal(run1.records[0].verdict, 'ALLOW_FILL_BLANK');
  assert.equal(run1.records[0].pre_email_gate_allow, true);
  assert.equal(run1.allowed_writes_count, 1);

  // 1a. Duplicate webhook_id replay -> ignored idempotently
  const dupWebhook = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_idemp_001',
      event_ts_utc: '2026-12-05T11:00:01Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_echo_1',
          live_fields: { jobtitle: '' },
          proposed_fields: { jobtitle: 'VP RevOps' },
        },
      ],
    },
    run1.next_state,
  );
  assert.equal(dupWebhook.batch_verdict, 'DUPLICATE_EXECUTION_IGNORED');
  assert.equal(dupWebhook.idempotent_replay, true);
  assert.equal(dupWebhook.idempotency_reason, 'DUPLICATE_WEBHOOK_ID');
  assert.equal(dupWebhook.pre_email_gate_allow, false);
  assert.equal(dupWebhook.allowed_writes_count, 0);

  // 1b. Duplicate payload_sha256 with new webhook_id -> ignored idempotently
  const dupHash = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_idemp_001_new_delivery',
      event_ts_utc: '2026-12-05T11:00:02Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_echo_1',
          live_fields: { jobtitle: '' },
          proposed_fields: { jobtitle: 'VP RevOps' },
        },
      ],
    },
    run1.next_state,
  );
  assert.equal(dupHash.batch_verdict, 'DUPLICATE_EXECUTION_IGNORED');
  assert.equal(dupHash.idempotent_replay, true);
  assert.equal(dupHash.idempotency_reason, 'DUPLICATE_PAYLOAD_SHA256');
  assert.equal(dupHash.pre_email_gate_allow, false);

  // 1c. CRM Self-Echo webhook: live_state now equals last_applied_state
  const selfEcho = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_crm_echo_002',
      event_ts_utc: '2026-12-05T11:00:03Z',
      source: 'N8N_MCP_AGENT',
      records: [
        {
          record_id: 'cnt_echo_1',
          live_fields: { jobtitle: 'VP RevOps' },
          proposed_fields: { jobtitle: 'VP RevOps' },
        },
      ],
    },
    run1.next_state,
  );
  assert.equal(selfEcho.records[0].verdict, 'SKIP_SELF_ECHO');
  assert.equal(selfEcho.records[0].self_echo_suppressed, true);
  assert.deepEqual(selfEcho.records[0].allowed_patch, {});
  assert.equal(selfEcho.records[0].pre_email_gate_allow, false);
  assert.equal(selfEcho.batch_verdict, 'SKIP_SELF_ECHO');
});

test('EDGE-2 (Engine): Out-of-order stale events (event_ts_utc <= last_reverted_at_utc & <= last_applied_at_utc)', () => {
  const s = createInitialState();
  s.records.cnt_stale_1 = {
    last_applied_fields: {},
    last_applied_sources: {},
    last_applied_at_utc: '2026-12-05T11:50:00.000Z',
    last_reverted_at_utc: '2026-12-05T12:00:00.000Z',
    manual_locked_fields: {},
  };

  // Strictly older than last_reverted_at_utc
  const older = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_stale_old',
      event_ts_utc: '2026-12-05T11:59:59.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_stale_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Old Title' } }],
    },
    s,
  );
  assert.equal(older.records[0].verdict, 'BLOCK_STALE_EVENT');
  assert.equal(older.records[0].pre_email_gate_allow, false);
  assert.deepEqual(older.records[0].allowed_patch, {});

  // Exact equality boundary (event_ts_utc === last_reverted_at_utc) -> still rejected
  const equalTs = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_stale_eq',
      event_ts_utc: '2026-12-05T12:00:00.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_stale_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Boundary Title' } }],
    },
    s,
  );
  assert.equal(equalTs.records[0].verdict, 'BLOCK_STALE_EVENT');
  assert.equal(equalTs.records[0].pre_email_gate_allow, false);

  // Strictly newer event succeeds
  const newer = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_fresh_after_revert',
      event_ts_utc: '2026-12-05T12:00:01.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_stale_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Fresh Title' } }],
    },
    s,
  );
  assert.equal(newer.records[0].verdict, 'ALLOW_FILL_BLANK');
  assert.equal(newer.records[0].pre_email_gate_allow, true);
  assert.equal(newer.records[0].allowed_patch.jobtitle, 'Fresh Title');

  // Out-of-order arrival older than last_applied_at_utc on a live record
  const staleAfterApply = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_stale_after_apply',
      event_ts_utc: '2026-12-05T12:00:01.000Z',
      source: 'ERP_STRIPE',
      records: [{ record_id: 'cnt_stale_1', live_fields: { jobtitle: 'Fresh Title' }, proposed_fields: { jobtitle: 'Delayed ERP Title' } }],
    },
    newer.next_state,
  );
  assert.equal(staleAfterApply.records[0].verdict, 'BLOCK_STALE_EVENT');
  assert.equal(staleAfterApply.records[0].pre_email_gate_allow, false);
});

test('EDGE-3 (Engine): Concurrent / double-trigger execution deduplication', () => {
  const s = createInitialState();
  // Active in-flight lock simulates concurrent worker executing the same batch
  s.in_flight_locks['batch_sync_900'] = {
    status: 'IN_PROGRESS',
    acquired_at_utc: '2026-12-05T13:00:00.000Z',
    execution_id: 'exec_worker_a',
  };

  const concurrent = evaluateWriteBatch(
    {
      dry_run: false,
      batch_id: 'batch_sync_900',
      webhook_id: 'wh_conc_b',
      event_ts_utc: '2026-12-05T13:00:04.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_conc_1', live_fields: { phone: '' }, proposed_fields: { phone: '+1-555-0144' } }],
    },
    s,
  );
  assert.equal(concurrent.batch_verdict, 'BLOCK_CONCURRENT_DUPLICATE');
  assert.equal(concurrent.concurrent_duplicate_blocked, true);
  assert.equal(concurrent.allowed_writes_count, 0);
  assert.equal(concurrent.pre_email_gate_allow, false);

  // Double-trigger sequential replay after completion executes strictly once
  const cleanState = createInitialState();
  const first = evaluateWriteBatch(
    {
      dry_run: false,
      batch_id: 'batch_once_901',
      webhook_id: 'wh_once_a',
      event_ts_utc: '2026-12-05T13:05:00.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_conc_2', live_fields: { phone: '' }, proposed_fields: { phone: '+1-555-0145' } }],
    },
    cleanState,
  );
  assert.equal(first.allowed_writes_count, 1);

  const second = evaluateWriteBatch(
    {
      dry_run: false,
      batch_id: 'batch_once_901',
      webhook_id: 'wh_once_b',
      event_ts_utc: '2026-12-05T13:05:01.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_conc_2', live_fields: { phone: '' }, proposed_fields: { phone: '+1-555-0145' } }],
    },
    first.next_state,
  );
  assert.equal(second.batch_verdict, 'DUPLICATE_EXECUTION_IGNORED');
  assert.equal(second.idempotent_replay, true);
  assert.equal(second.allowed_writes_count, 0);
  assert.equal(second.pre_email_gate_allow, false);
});

test('EDGE-4 (Engine): Partial manual edit on ANY single watched field blocks edited field, allows blank field, marks active rules SKIPPED_MANUAL_EDIT', () => {
  // Scenario A: Rep edits ONLY `phone` (drift from last_applied_fields) while `jobtitle` stays blank
  const s = createInitialState();
  s.records.cnt_partial_1 = {
    last_applied_fields: { phone: '+1-555-0100', jobtitle: '' },
    last_applied_sources: { phone: 'CLAY_ENRICHMENT' },
    last_applied_at_utc: '2026-12-05T13:00:00.000Z',
    last_reverted_at_utc: null,
    manual_locked_fields: {},
  };
  s.active_rules = {
    rule_clay_enrich_a: {
      fields: ['phone', 'jobtitle'],
      memberships: {
        'cnt_partial_1::phone': { status: 'ACTIVE' },
        'cnt_partial_1::jobtitle': { status: 'ACTIVE' },
      },
    },
    rule_mcp_sync_b: {
      fields: ['phone'],
      memberships: {
        cnt_partial_1: { status: 'ACTIVE' },
      },
    },
  };

  const res = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_partial_1',
      event_ts_utc: '2026-12-05T14:00:00.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_partial_1',
          // Rep manually changed phone to +1-555-0192; jobtitle stayed blank
          live_fields: { phone: '+1-555-0192', jobtitle: '' },
          proposed_fields: { phone: '+1-555-0999', jobtitle: 'VP Revenue Operations' },
        },
      ],
    },
    s,
  );

  const rec = res.records[0];
  assert.equal(rec.verdict, 'PARTIAL_ALLOW');
  assert.equal(rec.pre_email_gate_allow, false, 'Fail-closed gate must stay false on PARTIAL_ALLOW');
  assert.deepEqual(rec.allowed_patch, { jobtitle: 'VP Revenue Operations' });
  assert.deepEqual(rec.blocked_fields, ['phone']);
  assert.ok(rec.manual_protected_fields.includes('phone'));
  assert.deepEqual(rec.manual_protected_rules, ['rule_clay_enrich_a', 'rule_mcp_sync_b']);
  assert.equal(
    res.next_state.active_rules.rule_clay_enrich_a.memberships['cnt_partial_1::phone'].status,
    'SKIPPED_MANUAL_EDIT',
  );
  assert.equal(
    res.next_state.active_rules.rule_clay_enrich_a.memberships['cnt_partial_1::jobtitle'].status,
    'ACTIVE',
  );
  assert.equal(
    res.next_state.active_rules.rule_mcp_sync_b.memberships.cnt_partial_1.status,
    'SKIPPED_MANUAL_EDIT',
  );

  // Scenario B: Verify EVERY single watched core field individually protects manual CRM_UI edits
  const watchedTargets = [
    ['phone', '+1-555-0192', '+1-555-0888'],
    ['jobtitle', 'Chief Revenue Officer', 'Sales Associate'],
    ['lifecyclestage', 'opportunity', 'customer'], // even forward move blocked when lower-rank source attempts to overwrite CRM_UI!
    ['hs_lead_status', 'IN_PROGRESS', 'NEW'],
    ['company', 'Verified Rep Co.', 'Scraped Co.'],
    ['hubspot_owner_id', 'owner_77', 'owner_99'],
  ];

  for (const [field, repVal, incomingVal] of watchedTargets) {
    const r = evaluateWriteBatch(
      {
        dry_run: false,
        webhook_id: `wh_watch_${field}`,
        event_ts_utc: '2026-12-05T14:10:00.000Z',
        source: 'CLAY_ENRICHMENT',
        records: [
          {
            record_id: `cnt_watch_${field}`,
            live_fields: { [field]: repVal, firstname: '' },
            properties_with_history: {
              [field]: [{ value: repVal, sourceType: 'CRM_UI', timestamp: '2026-12-05T14:05:00.000Z' }],
            },
            proposed_fields: { [field]: incomingVal, firstname: 'Alex' },
          },
        ],
      },
      createInitialState(),
    );
    assert.deepEqual(r.records[0].blocked_fields, [field], `Manual CRM_UI edit on ${field} must be blocked`);
    assert.deepEqual(r.records[0].allowed_patch, { firstname: 'Alex' }, `Untouched blank field must still fill alongside protected ${field}`);
  }
});

test('EDGE-5 (Engine): N >= 3 overlapping source-precedence conflicts converge identically across 3 arrival orders (1->2->3, 2->1->3, 3->2->1)', () => {
  const candidates = {
    1: { source: 'CRM_UI', value: '+1-555-0101' },
    2: { source: 'ERP_STRIPE', value: '+1-555-0202' },
    3: { source: 'CLAY_ENRICHMENT', value: '+1-555-0303' },
  };
  const arrivalOrders = [
    [1, 2, 3],
    [2, 1, 3],
    [3, 2, 1],
  ];

  const finalResults = [];
  for (const order of arrivalOrders) {
    let state = createInitialState();
    let livePhone = '';
    let liveSource = null;

    order.forEach((rankKey, idx) => {
      const event = candidates[rankKey];
      const ts = `2026-12-05T15:00:0${idx + 1}.000Z`;
      const res = evaluateWriteBatch(
        {
          dry_run: false,
          webhook_id: `wh_order_${order.join('')}_step_${idx}`,
          event_ts_utc: ts,
          source: event.source,
          records: [
            {
              record_id: 'cnt_overlap_3',
              live_fields: { phone: livePhone },
              ...(liveSource ? { live_sources: { phone: liveSource } } : {}),
              proposed_fields: { phone: event.value },
            },
          ],
        },
        state,
      );
      if (res.records[0].allowed_patch.phone) {
        livePhone = res.records[0].allowed_patch.phone;
        liveSource = event.source;
      }
      state = res.next_state;
    });

    finalResults.push({ order: order.join('->'), livePhone, liveSource });
    assert.equal(livePhone, '+1-555-0101', `Order ${order.join('->')} must converge to Rank 1 CRM_UI value`);
    assert.equal(liveSource, 'CRM_UI', `Order ${order.join('->')} must converge to CRM_UI authority`);
  }

  // Also verify 3 automated sources (ranks 2, 3, 4) across 3 orders converge to ERP_STRIPE (rank 2)
  const autoCandidates = {
    2: { source: 'ERP_STRIPE', value: 'Stripe Legal LLC' },
    3: { source: 'CLAY_ENRICHMENT', value: 'Clay Enriched Inc' },
    4: { source: 'N8N_MCP_AGENT', value: 'MCP Guessed Co' },
  };
  for (const order of [
    [2, 3, 4],
    [3, 2, 4],
    [4, 3, 2],
  ]) {
    let state = createInitialState();
    let liveCompany = '';
    let liveSource = null;
    order.forEach((rk, idx) => {
      const ev = autoCandidates[rk];
      const res = evaluateWriteBatch(
        {
          dry_run: false,
          webhook_id: `wh_auto_${order.join('')}_${idx}`,
          event_ts_utc: `2026-12-05T15:10:0${idx + 1}.000Z`,
          source: ev.source,
          records: [
            {
              record_id: 'cnt_overlap_auto',
              live_fields: { company: liveCompany },
              ...(liveSource ? { live_sources: { company: liveSource } } : {}),
              proposed_fields: { company: ev.value },
            },
          ],
        },
        state,
      );
      if (res.records[0].allowed_patch.company) {
        liveCompany = res.records[0].allowed_patch.company;
        liveSource = ev.source;
      }
      state = res.next_state;
    });
    assert.equal(liveCompany, 'Stripe Legal LLC');
    assert.equal(liveSource, 'ERP_STRIPE');
  }
});

test('EDGE-6 (Engine): Deleted/missing external CRM contact IDs succeed for remaining rows and report deletedRecords', () => {
  const res = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_deleted_mix_1',
      event_ts_utc: '2026-12-05T16:00:00.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_valid_1',
          live_fields: { jobtitle: '' },
          proposed_fields: { jobtitle: 'RevOps Director' },
        },
        {
          record_id: 'cnt_deleted_404',
          crm_status: 404,
          live_record: null,
          proposed_fields: { jobtitle: 'Ghost Record' },
        },
        {
          record_id: 'cnt_deleted_flag',
          deleted: true,
          proposed_fields: { phone: '+1-555-0199' },
        },
        {
          record_id: 'cnt_valid_2',
          live_fields: { company: '' },
          proposed_fields: { company: 'Acme Systems' },
        },
      ],
    },
    createInitialState(),
  );

  assert.equal(res.allowed_writes_count, 2);
  assert.equal(res.batch_verdict, 'PARTIAL_ALLOW_WITH_DELETED_RECORDS');
  assert.equal(res.records[0].verdict, 'ALLOW_FILL_BLANK');
  assert.equal(res.records[0].pre_email_gate_allow, true);
  assert.equal(res.records[1].verdict, 'SKIP_DELETED_RECORD');
  assert.equal(res.records[1].pre_email_gate_allow, false);
  assert.equal(res.records[2].verdict, 'SKIP_DELETED_RECORD');
  assert.equal(res.records[3].verdict, 'ALLOW_FILL_BLANK');
  assert.equal(res.records[3].pre_email_gate_allow, true);
  assert.equal(res.deletedRecords.length, 2);
  assert.deepEqual(
    res.deletedRecords.map((d) => d.record_id),
    ['cnt_deleted_404', 'cnt_deleted_flag'],
  );
  assert.ok(res.warnings.includes('DELETED_RECORDS_DETECTED:2'));
});

test('EDGE-7a (Engine): Exact piecewise integer HubSpot & Clay credit-bleed test vectors + boundary/negative/float/overflow guards', () => {
  // Vector 1: 3,000 x 3 -> 27,000 USDc
  const v1 = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 3000, actionsPerRecord: 3, freeCredits: 0, portals: 1 });
  assert.equal(v1.hs_bleed_portal_usdc, 27000);
  assert.equal(v1.hs_bleed_agency_usdc, 27000);
  assert.equal(v1.credits_hc, 2700000);
  assert.ok(Number.isSafeInteger(v1.hs_bleed_portal_usdc));

  // Vector 2: 10,000 x 3 -> 70,000 USDc
  const v2 = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 10000, actionsPerRecord: 3, freeCredits: 0, portals: 1 });
  assert.equal(v2.tier_breakdown.t1_actions, 10000);
  assert.equal(v2.tier_breakdown.t2_actions, 20000);
  assert.equal(v2.hs_bleed_portal_usdc, 70000);

  // Vector 3: 10 portals x 2,500 x 3 -> 225,000 USDc
  const v3 = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 2500, actionsPerRecord: 3, freeCredits: 0, portals: 10 });
  assert.equal(v3.hs_bleed_portal_usdc, 22500);
  assert.equal(v3.hs_bleed_agency_usdc, 225000);

  // Vector 4: 1,000 dup Clay rows x 3 DC -> 16,020 USDc
  const v4 = calculateHubSpotStagingBleedUsdc({
    recordsPerPortal: 0,
    actionsPerRecord: 3,
    freeCredits: 0,
    portals: 1,
    dupClayRows: 1000,
    dataCreditsPerRow: 3,
  });
  assert.equal(v4.clay_data_credits_usdc, 15000);
  assert.equal(v4.clay_actions_usdc, 1020);
  assert.equal(v4.clay_bleed_usdc, 16020);

  // Tier 3 & Tier 4 integer ceiling + 10-credit billing increment check
  const t3 = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 55001, actionsPerRecord: 1, freeCredits: 0, portals: 1 });
  // 10000*300 + 45000*200 + 1*50 = 12,000,050 hc -> ceil = 120,001 credits -> 10-credit ceil = 120,010 USDc
  assert.equal(t3.credits_hc, 12000050);
  assert.equal(t3.credits_used, 120001);
  assert.equal(t3.hs_bleed_portal_usdc, 120010);

  const t4 = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 100001, actionsPerRecord: 1, freeCredits: 500, portals: 1 });
  // 10000*300 + 45000*200 + 45000*50 + 1*10 = 14,250,010 hc -> ceil = 142,501 - 500 = 142,001 -> 142,010 USDc
  assert.equal(t4.credits_used, 142501);
  assert.equal(t4.billable_credits, 142001);
  assert.equal(t4.hs_bleed_portal_usdc, 142010);

  // Boundary: 0 counts
  const zeroRes = calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 0, actionsPerRecord: 0, freeCredits: 0, portals: 0, dupClayRows: 0, dataCreditsPerRow: 0 });
  assert.equal(zeroRes.total_monthly_bleed_usdc, 0);
  assert.ok(zeroRes.warnings.includes('ZERO_RECORDS_PER_PORTAL'));
  assert.ok(zeroRes.warnings.includes('ZERO_PORTALS'));

  // Boundary: Negative counts rejected
  assert.throws(
    () => calculateHubSpotStagingBleedUsdc({ recordsPerPortal: -1, actionsPerRecord: 3 }),
    /NEGATIVE_COUNT_REJECTED/,
  );
  assert.throws(
    () => calculateHubSpotStagingBleedUsdc({ dupClayRows: -10 }),
    /NEGATIVE_COUNT_REJECTED/,
  );

  // Boundary: Floating-point inputs rejected
  assert.throws(
    () => calculateHubSpotStagingBleedUsdc({ recordsPerPortal: 100.5 }),
    /INVALID_INTEGER_INPUT/,
  );

  // Boundary: Integer overflow rejected cleanly
  assert.throws(
    () => calculateHubSpotStagingBleedUsdc({ recordsPerPortal: Number.MAX_SAFE_INTEGER, actionsPerRecord: 3, portals: 10 }),
    /INTEGER_OVERFLOW/,
  );
});

test('EDGE-7b (Engine): 100% sentinel/empty payload & bulk velocity cap circuit breaker', () => {
  // 100% sentinel/empty payload
  const sentRes = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_sentinel_100pct',
      event_ts_utc: '2026-12-05T17:00:00.000Z',
      source: 'N8N_MCP_AGENT',
      records: [
        {
          record_id: 'cnt_sent_1',
          live_fields: { phone: '+1-555-0192', company: 'Acme Corp', jobtitle: '' },
          proposed_fields: {
            phone: '',
            company: 'N/A',
            jobtitle: 'Unknown',
            firstname: 'null',
            lastname: 'None',
            city: '-',
          },
        },
      ],
    },
    createInitialState(),
  );
  assert.equal(sentRes.allowed_writes_count, 0);
  assert.equal(sentRes.records[0].verdict, 'BLOCK_SENTINEL');
  assert.equal(sentRes.records[0].pre_email_gate_allow, false);
  assert.deepEqual(sentRes.records[0].allowed_patch, {});
  assert.ok(sentRes.records[0].warnings.includes('ALL_FIELDS_SENTINEL_OR_EMPTY'));
  assert.ok(sentRes.warnings.includes('ALL_FIELDS_SENTINEL_OR_EMPTY'));

  // Bulk velocity circuit breaker (max_writes_per_window = 3; window already has 2 writes + 2 proposed = 4 > 3)
  const sVel = createInitialState();
  sVel.velocity_log = [{ ts_utc: '2026-12-05T17:05:00.000Z', write_count: 2 }];

  const velRes = evaluateWriteBatch(
    {
      dry_run: false,
      webhook_id: 'wh_vel_trip',
      event_ts_utc: '2026-12-05T17:05:20.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        { record_id: 'cnt_v1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'A' } },
        { record_id: 'cnt_v2', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'B' } },
      ],
    },
    sVel,
    { max_writes_per_window: 3, velocity_window_seconds: 60 },
  );
  assert.equal(velRes.velocity_circuit_breaker_tripped, true);
  assert.equal(velRes.batch_verdict, 'BLOCK_VELOCITY_CAP_EXCEEDED');
  assert.equal(velRes.pre_email_gate_allow, false);
  assert.equal(velRes.allowed_writes_count, 0);
  assert.deepEqual(velRes.records[0].allowed_patch, {});
  assert.deepEqual(velRes.records[1].allowed_patch, {});
  assert.equal(velRes.records[0].verdict, 'BLOCK_VELOCITY_CAP');
  assert.deepEqual(velRes.next_state, sVel, 'Velocity trip must fail-closed and roll back state cleanly');
});

// ============================================================================
// SECTION C: n8n Workflow JSON Structural Validation + Live Embedded JS Execution
// ============================================================================

test('N8N-STRUCT: Valid importable n8n v1+ workflow JSON with required nodes, sticky notes, 2-node fail-closed breaker, zero secrets', () => {
  const wf = loadN8nWorkflow();
  assert.equal(wf.name, 'WriteGuard for CRM — Pre-Write Firewall v1.0');
  assert.ok(!wf.name.toLowerCase().includes('hubspot'), 'Product/workflow brand name must NEVER contain HubSpot');
  assert.equal(wf.active, false, 'Imported workflow must default to inactive/safe');
  assert.ok(Array.isArray(wf.nodes) && wf.nodes.length >= 10);

  const nodeNames = new Set();
  const nodeIds = new Set();
  for (const n of wf.nodes) {
    assert.ok(!nodeNames.has(n.name), `Duplicate node name: ${n.name}`);
    assert.ok(!nodeIds.has(n.id), `Duplicate node id: ${n.id}`);
    nodeNames.add(n.name);
    nodeIds.add(n.id);
  }

  // Verify every connection references real nodes
  for (const [srcName, conn] of Object.entries(wf.connections)) {
    assert.ok(nodeNames.has(srcName), `Connection source missing: ${srcName}`);
    for (const branch of conn.main || []) {
      for (const target of branch) {
        assert.ok(nodeNames.has(target.node), `Connection target missing: ${target.node}`);
      }
    }
  }

  // Required node types
  const webhook = wf.nodes.find((n) => n.type === 'n8n-nodes-base.webhook');
  assert.equal(webhook.parameters.httpMethod, 'POST');
  assert.equal(webhook.parameters.path, 'writeguard/evaluate');

  const stickies = wf.nodes.filter((n) => n.type === 'n8n-nodes-base.stickyNote');
  assert.ok(stickies.length >= 3, 'Must include descriptive canvas Sticky Notes');

  const httpPatch = wf.nodes.find((n) => n.type === 'n8n-nodes-base.httpRequest');
  assert.equal(httpPatch.parameters.method, 'PATCH');
  assert.ok(httpPatch.parameters.jsonBody.includes('$json.allowed_patch'));
  assert.equal(
    httpPatch.credentials.hubspotOAuth2Api.id,
    'REPLACE_WITH_YOUR_HUBSPOT_OAUTH2_CREDENTIAL_ID',
    'Must use placeholder OAuth credential only',
  );

  const ifNodes = wf.nodes.filter((n) => n.type === 'n8n-nodes-base.if');
  assert.ok(ifNodes.length >= 3, 'Must include Dry-Run Gate + 2-Node Fail-Closed Pre-Email Circuit Breaker');

  const breaker1 = wf.nodes.find((n) => n.id === 'wg-breaker-node1-05');
  assert.ok(breaker1, 'Circuit Breaker Node 1 must exist');
  const breaker1Vals = breaker1.parameters.conditions.conditions.map((c) => c.rightValue).sort();
  assert.deepEqual(breaker1Vals, ['ALLOW', 'ALLOW_FILL_BLANK']);

  const responders = wf.nodes.filter((n) => n.type === 'n8n-nodes-base.respondToWebhook');
  assert.ok(responders.length >= 2, 'Must include structured Respond-to-Webhook JSON diff nodes');
});

test('N8N-VM-01: Extracted embedded n8n jsCode passes Edge Cases 1, 2, 3 (Self-Echo, Idempotency, Stale Event, Concurrency)', () => {
  const staticData = {};

  // Step 1: Default dry_run=true works safely
  const dryItems = runN8nCodeNode(
    {
      webhook_id: 'n8n_wh_dry',
      event_ts_utc: '2026-12-05T18:00:00Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_n8n_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Head of RevOps' } }],
    },
    staticData,
  );
  assert.equal(dryItems[0].json.dry_run, true);
  assert.equal(dryItems[0].json.pre_email_gate_allow, false);
  assert.equal(staticData.writeguard_state, undefined, 'Dry-run must not persist staticData');

  // Step 2: Live execution commits to workflow static data
  const liveItems = runN8nCodeNode(
    {
      dry_run: false,
      webhook_id: 'n8n_wh_live_1',
      event_ts_utc: '2026-12-05T18:01:00Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_n8n_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Head of RevOps' } }],
    },
    staticData,
  );
  assert.equal(liveItems[0].json.verdict, 'ALLOW_FILL_BLANK');
  assert.equal(liveItems[0].json.pre_email_gate_allow, true);
  assert.ok(staticData.writeguard_state, 'Live execution must persist state to staticData');

  // Edge Case 1a: Duplicate webhook_id via n8n staticData
  const dupItems = runN8nCodeNode(
    {
      dry_run: false,
      webhook_id: 'n8n_wh_live_1',
      event_ts_utc: '2026-12-05T18:01:05Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_n8n_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Head of RevOps' } }],
    },
    staticData,
  );
  assert.equal(dupItems[0].json.idempotent_replay, true);
  assert.equal(dupItems[0].json.pre_email_gate_allow, false);

  // Edge Case 1b: Self-echo webhook via n8n staticData
  const echoItems = runN8nCodeNode(
    {
      dry_run: false,
      webhook_id: 'n8n_wh_echo_2',
      event_ts_utc: '2026-12-05T18:01:10Z',
      source: 'N8N_MCP_AGENT',
      records: [{ record_id: 'cnt_n8n_1', live_fields: { jobtitle: 'Head of RevOps' }, proposed_fields: { jobtitle: 'Head of RevOps' } }],
    },
    staticData,
  );
  assert.equal(echoItems[0].json.verdict, 'SKIP_SELF_ECHO');
  assert.equal(echoItems[0].json.pre_email_gate_allow, false);

  // Edge Case 2: Out-of-order stale event <= last_reverted_at_utc
  staticData.writeguard_state.records.cnt_n8n_1.last_reverted_at_utc = '2026-12-05T18:05:00.000Z';
  const staleItems = runN8nCodeNode(
    {
      dry_run: false,
      webhook_id: 'n8n_wh_stale_3',
      event_ts_utc: '2026-12-05T18:04:59.000Z',
      source: 'ERP_STRIPE',
      records: [{ record_id: 'cnt_n8n_1', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Stale' } }],
    },
    staticData,
  );
  assert.equal(staleItems[0].json.verdict, 'BLOCK_STALE_EVENT');
  assert.equal(staleItems[0].json.pre_email_gate_allow, false);

  // Edge Case 3: Concurrent in-flight lock rejection
  staticData.writeguard_state.in_flight_locks['n8n_batch_conc'] = {
    status: 'IN_PROGRESS',
    acquired_at_utc: '2026-12-05T18:06:00.000Z',
  };
  const concItems = runN8nCodeNode(
    {
      dry_run: false,
      batch_id: 'n8n_batch_conc',
      webhook_id: 'n8n_wh_conc_4',
      event_ts_utc: '2026-12-05T18:06:10.000Z',
      source: 'CLAY_ENRICHMENT',
      records: [{ record_id: 'cnt_n8n_2', live_fields: { phone: '' }, proposed_fields: { phone: '+1-555-0100' } }],
    },
    staticData,
  );
  assert.equal(concItems[0].json.concurrent_duplicate_blocked, true);
  assert.equal(concItems[0].json.pre_email_gate_allow, false);
});

test('N8N-VM-02: Extracted embedded n8n jsCode passes Edge Cases 4, 5, 6, 7 (Partial Edit, 3-Order Convergence, Deleted Records, Velocity, Credit Bleed)', () => {
  // Edge Case 4: Partial manual edit in embedded n8n engine
  const partialState = createInitialState();
  partialState.active_rules = {
    rule_n8n_sync: { fields: ['phone', 'jobtitle'], memberships: { 'cnt_p1::phone': { status: 'ACTIVE' } } },
  };
  const partialItems = runN8nCodeNode({
    state: partialState,
    batch: {
      dry_run: false,
      webhook_id: 'n8n_wh_partial',
      event_ts_utc: '2026-12-05T19:00:00Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        {
          record_id: 'cnt_p1',
          live_fields: { phone: '+1-555-0192', jobtitle: '' },
          live_sources: { phone: 'CRM_UI' },
          proposed_fields: { phone: '+1-555-0100', jobtitle: 'GTM Engineer' },
        },
      ],
    },
  });
  assert.equal(partialItems[0].json.verdict, 'PARTIAL_ALLOW');
  assert.deepEqual(partialItems[0].json.allowed_patch, { jobtitle: 'GTM Engineer' });
  assert.deepEqual(partialItems[0].json.blocked_fields, ['phone']);
  assert.deepEqual(partialItems[0].json.manual_protected_rules, ['rule_n8n_sync']);
  assert.equal(partialItems[0].json.pre_email_gate_allow, false);

  // Edge Case 5: 3 arrival orders inside embedded n8n engine
  const sources = {
    1: { source: 'CRM_UI', value: '+1-555-1111' },
    2: { source: 'ERP_STRIPE', value: '+1-555-2222' },
    3: { source: 'CLAY_ENRICHMENT', value: '+1-555-3333' },
  };
  for (const order of [
    [1, 2, 3],
    [2, 1, 3],
    [3, 2, 1],
  ]) {
    const sd = {};
    let curVal = '';
    let curSrc = null;
    order.forEach((rk, i) => {
      const out = runN8nCodeNode(
        {
          dry_run: false,
          webhook_id: `n8n_ord_${order.join('')}_${i}`,
          event_ts_utc: `2026-12-05T19:10:0${i + 1}Z`,
          source: sources[rk].source,
          records: [
            {
              record_id: 'cnt_n8n_3ord',
              live_fields: { phone: curVal },
              ...(curSrc ? { live_sources: { phone: curSrc } } : {}),
              proposed_fields: { phone: sources[rk].value },
            },
          ],
        },
        sd,
      );
      if (out[0].json.allowed_patch.phone) {
        curVal = out[0].json.allowed_patch.phone;
        curSrc = sources[rk].source;
      }
    });
    assert.equal(curVal, '+1-555-1111');
    assert.equal(curSrc, 'CRM_UI');
  }

  // Edge Case 6: Deleted records + valid records in same n8n batch
  const delItems = runN8nCodeNode({
    dry_run: false,
    webhook_id: 'n8n_wh_del_mix',
    event_ts_utc: '2026-12-05T19:20:00Z',
    source: 'CLAY_ENRICHMENT',
    records: [
      { record_id: 'cnt_ok', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'Ops Lead' } },
      { record_id: 'cnt_gone', crm_status: 404, live_record: null, proposed_fields: { jobtitle: 'Missing' } },
    ],
  });
  assert.equal(delItems.length, 2);
  assert.equal(delItems[0].json.verdict, 'ALLOW_FILL_BLANK');
  assert.equal(delItems[1].json.verdict, 'SKIP_DELETED_RECORD');
  assert.equal(delItems[0].json.deletedRecords.length, 1);
  assert.equal(delItems[0].json.deletedRecords[0].record_id, 'cnt_gone');

  // Edge Case 7: Velocity cap + 100% sentinel + integer credit bleed via n8n embedded code
  const velItems = runN8nCodeNode({
    policy: { max_writes_per_window: 1, velocity_window_seconds: 60 },
    staging_metrics: { recordsPerPortal: 3000, actionsPerRecord: 3, freeCredits: 0, portals: 1, dupClayRows: 1000, dataCreditsPerRow: 3 },
    batch: {
      dry_run: false,
      webhook_id: 'n8n_wh_vel_cap',
      event_ts_utc: '2026-12-05T19:30:00Z',
      source: 'CLAY_ENRICHMENT',
      records: [
        { record_id: 'cnt_a', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'A' } },
        { record_id: 'cnt_b', live_fields: { jobtitle: '' }, proposed_fields: { jobtitle: 'B' } },
      ],
    },
  });
  assert.equal(velItems[0].json.velocity_circuit_breaker_tripped, true);
  assert.equal(velItems[0].json.verdict, 'BLOCK_VELOCITY_CAP');
  assert.equal(velItems[0].json.pre_email_gate_allow, false);
  assert.equal(velItems[0].json.staging_bleed_estimate_usdc.hs_bleed_portal_usdc, 27000);
  assert.equal(velItems[0].json.staging_bleed_estimate_usdc.clay_bleed_usdc, 16020);

  // Edge Case 7 (continued): 100% sentinel/empty payload in embedded n8n code
  const sentItems = runN8nCodeNode({
    dry_run: false,
    webhook_id: 'n8n_wh_sentinel_all',
    event_ts_utc: '2026-12-05T19:31:00Z',
    source: 'N8N_MCP_AGENT',
    records: [
      {
        record_id: 'cnt_sent_n8n',
        live_fields: { phone: '+1-555-0192', company: 'Acme Corp' },
        proposed_fields: { phone: '', company: 'N/A', jobtitle: 'Unknown', firstname: 'None', lastname: 'null', city: '-' },
      },
    ],
  });
  assert.equal(sentItems[0].json.verdict, 'BLOCK_SENTINEL');
  assert.equal(sentItems[0].json.pre_email_gate_allow, false);
  assert.deepEqual(sentItems[0].json.allowed_patch, {});
  assert.ok(sentItems[0].json.warnings.includes('ALL_FIELDS_SENTINEL_OR_EMPTY'));
});

// ============================================================================
// SECTION D: Bundle CSV Integrity, X-Ray Kit & Polar AUP / Brand Compliance
// ============================================================================

test('BUNDLE-CSV: clay-staging-eliminator-schema.csv has exact 32 valid policy rows across Contact/Company/Deal', () => {
  const raw = fs.readFileSync(CSV_SCHEMA_PATH, 'utf8').trim();
  const lines = raw.split(/\r?\n/);
  assert.equal(lines.length, 33, `Expected 1 header + 32 data rows = 33 lines (got ${lines.length})`);

  const headers = lines[0].split(',');
  assert.ok(headers.includes('precedence_rank'));
  assert.ok(headers.includes('allow_blank_fill'));
  assert.ok(headers.includes('monotonic_lock'));
  assert.ok(headers.includes('sentinel_block'));
  assert.ok(headers.includes('legacy_retirement_action'));

  const objectsSeen = new Set();
  const ranksSeen = new Set();
  const ruleIds = new Set();

  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(',');
    assert.equal(cols.length, headers.length, `Row ${i} column count mismatch`);
    const row = Object.fromEntries(headers.map((h, idx) => [h, cols[idx]]));
    assert.ok(!ruleIds.has(row.rule_id), `Duplicate rule_id: ${row.rule_id}`);
    ruleIds.add(row.rule_id);
    objectsSeen.add(row.crm_object);
    const rank = Number(row.precedence_rank);
    assert.ok(Number.isSafeInteger(rank) && rank >= 1 && rank <= 5, `Invalid rank on ${row.rule_id}`);
    ranksSeen.add(rank);
    assert.ok(['true', 'false'].includes(row.allow_blank_fill));
    assert.ok(['true', 'false'].includes(row.monotonic_lock));
    assert.ok(['true', 'false'].includes(row.sentinel_block));
    assert.ok(row.legacy_shadow_property.startsWith('clay_staging_'));
    assert.ok(row.legacy_retirement_action.length > 5);
  }

  assert.deepEqual(Array.from(objectsSeen).sort(), ['company', 'contact', 'deal']);
  assert.deepEqual(Array.from(ranksSeen).sort((a, b) => a - b), [1, 2, 3, 4, 5]);
});

test('BUNDLE-COMPLIANCE: Polar AUP (2026-10-01), Zero Secrets/PII, Brand Name & /search API Constraint', () => {
  const filesToScan = [
    { name: 'firewall-engine.mjs', content: fs.readFileSync(ENGINE_PATH, 'utf8') },
    { name: 'prewrite-firewall-n8n-v1.0.json', content: fs.readFileSync(N8N_WORKFLOW_PATH, 'utf8') },
    { name: 'clay-staging-eliminator-schema.csv', content: fs.readFileSync(CSV_SCHEMA_PATH, 'utf8') },
    { name: 'readonly-xray-audit-kit.md', content: fs.readFileSync(XRAY_KIT_PATH, 'utf8') },
  ];
  const readmePath = path.join(__dirname, '..', 'README.md');
  if (fs.existsSync(readmePath)) {
    filesToScan.push({ name: 'README.md', content: fs.readFileSync(readmePath, 'utf8') });
  }

  const bannedAupPatterns = [
    /\bpre-order\b/i,
    /\bpaid waitlist\b/i,
    /\bwaitlist\b/i,
    /\baudit service\b/i,
    /\bconsulting\b/i,
    /\blead-gen\b/i,
    /\blead generation\b/i,
    /\boutreach tool\b/i,
    /\bcold email\b/i,
  ];
  const secretPatterns = [
    /pat-na1-[a-z0-9-]{8,}/i,
    /pat-eu1-[a-z0-9-]{8,}/i,
    /sk_live_[a-zA-Z0-9]{10,}/,
    /ghp_[a-zA-Z0-9]{20,}/,
  ];

  for (const file of filesToScan) {
    for (const pat of bannedAupPatterns) {
      assert.equal(pat.test(file.content), false, `Polar AUP forbidden wording (${pat}) detected in ${file.name}`);
    }
    for (const pat of secretPatterns) {
      assert.equal(pat.test(file.content), false, `Potential hardcoded secret (${pat}) detected in ${file.name}`);
    }
  }

  // Verify X-Ray kit explicitly documents /search propertiesWithHistory limitation and 10-point scorecard
  const kit = fs.readFileSync(XRAY_KIT_PATH, 'utf8');
  assert.ok(kit.includes('WriteGuard for CRM'), 'Brand name WriteGuard for CRM required');
  assert.ok(kit.includes('/crm/v3/objects/contacts/search'), 'Must document /search constraint');
  assert.ok(kit.includes('propertiesWithHistory'), 'Must document propertiesWithHistory usage');
  assert.ok(kit.includes('27,000 USDc/mo'), 'Must include 27,000 USDc worked scenario');
  assert.ok(kit.includes('70,000 USDc/mo'), 'Must include 70,000 USDc worked scenario');
  assert.ok(kit.includes('225,000 USDc/mo'), 'Must include 225,000 USDc worked scenario');
  assert.ok(kit.includes('16,020 USDc/mo'), 'Must include 16,020 USDc worked scenario');
  assert.equal(DEFAULT_SOURCE_PRECEDENCE.CRM_UI, 1);
});

// ============================================================================
// RUNNER
// ============================================================================

let passed = 0;
let failed = 0;

console.log('=== WriteGuard for CRM v1.0 — Automated Firewall & Bundle Verification ===\n');
for (const t of tests) {
  try {
    await t.fn();
    passed += 1;
    console.log(`[PASS] ${t.name}`);
  } catch (err) {
    failed += 1;
    console.error(`[FAIL] ${t.name}`);
    console.error(`       ${err && err.stack ? err.stack : err}`);
  }
}

console.log(`\n=== SUMMARY: ${passed} / ${tests.length} PASSED (${failed} FAILED) ===`);
if (failed > 0 || passed === 0) {
  process.exit(1);
}
