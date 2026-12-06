/**
 * WriteGuard for CRM — Deterministic Pre-Write Firewall Engine (v1.0.0)
 *
 * B2B CRM Schema-Integrity & API Write-Governance Software.
 * Pure, deterministic, stateless, zero-dependency ES module.
 *
 * Invariants:
 *  - ZERO floating-point arithmetic for money or credits (100% integer USDc / credits_hc via BigInt).
 *  - ALL timestamps strictly UTC ISO-8601 (YYYY-MM-DDTHH:mm:ss(.sss)?Z).
 *  - Stateless execution (zero filesystem / disk writes; pure state-in -> next_state-out).
 *  - Fail-closed defaults: dry_run = true, pre_email_gate_allow = false unless explicitly
 *    executed (dry_run === false) with verdict === 'ALLOW' || verdict === 'ALLOW_FILL_BLANK'.
 */

export const ENGINE_VERSION = '1.0.0';

/**
 * 5-Tier Source Precedence Matrix (lower integer = higher authority).
 */
export const DEFAULT_SOURCE_PRECEDENCE = Object.freeze({
  CRM_UI: 1,
  ERP_STRIPE: 2,
  CLAY_ENRICHMENT: 3,
  N8N_MCP_AGENT: 4,
  WEB_FORM: 5,
});

const SOURCE_ALIASES = Object.freeze({
  CRM_UI: 'CRM_UI',
  HUMAN_UI: 'CRM_UI',
  REP_EDIT: 'CRM_UI',
  ERP_STRIPE: 'ERP_STRIPE',
  ERP: 'ERP_STRIPE',
  STRIPE: 'ERP_STRIPE',
  BILLING: 'ERP_STRIPE',
  CLAY_ENRICHMENT: 'CLAY_ENRICHMENT',
  CLAY: 'CLAY_ENRICHMENT',
  ENRICHMENT: 'CLAY_ENRICHMENT',
  N8N_MCP_AGENT: 'N8N_MCP_AGENT',
  N8N: 'N8N_MCP_AGENT',
  N8N_WEBHOOK: 'N8N_MCP_AGENT',
  MCP: 'N8N_MCP_AGENT',
  MCP_AGENT: 'N8N_MCP_AGENT',
  AI_AGENT: 'N8N_MCP_AGENT',
  INTEGRATION: 'N8N_MCP_AGENT',
  API: 'N8N_MCP_AGENT',
  WORKFLOW: 'N8N_MCP_AGENT',
  WEB_FORM: 'WEB_FORM',
  FORM: 'WEB_FORM',
});

/**
 * Monotonic lifecycle stage order (higher integer = later funnel stage).
 */
export const LIFECYCLE_STAGE_ORDER = Object.freeze({
  subscriber: 1,
  lead: 2,
  marketingqualifiedlead: 3,
  salesqualifiedlead: 4,
  opportunity: 5,
  customer: 6,
  evangelist: 7,
});

/**
 * Lowercased sentinel / placeholder strings blocked from clobbering or polluting CRM fields.
 */
export const DEFAULT_SENTINEL_VALUES = Object.freeze([
  '',
  'null',
  'n/a',
  'none',
  'unknown',
  '-',
  '--',
  'na',
  'undefined',
  'tbd',
]);

/**
 * Default watched CRM fields protected against unauthorized automated overwrites
 * and tracked for partial manual edits.
 */
export const DEFAULT_WATCHED_FIELDS = Object.freeze([
  'phone',
  'mobilephone',
  'jobtitle',
  'lifecyclestage',
  'hs_lead_status',
  'company',
  'hubspot_owner_id',
  'email',
  'firstname',
  'lastname',
]);

/**
 * Default fail-closed governance policy.
 */
export const DEFAULT_POLICY = Object.freeze({
  dry_run: true,
  source_precedence: DEFAULT_SOURCE_PRECEDENCE,
  watched_fields: DEFAULT_WATCHED_FIELDS,
  sentinel_values: DEFAULT_SENTINEL_VALUES,
  monotonic_fields: Object.freeze(['lifecyclestage']),
  blank_fill_allowed: true,
  allow_same_rank_overwrite: false,
  allow_crm_ui_lifecycle_downgrade: false,
  max_writes_per_window: 250,
  velocity_window_seconds: 60,
  max_batch_size: 500,
  lock_ttl_seconds: 300,
  dedup_by_payload_hash: true,
  high_block_rate_threshold_pct: 50,
  actions_per_record_estimate: 3,
});

const UTC_ISO8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Pure deterministic zero-dependency FIPS 180-4 SHA-256 (returns lowercase 64-char hex).
 * Safe for Node.js, Edge Workers, and n8n sandboxed Code nodes without `require('crypto')`.
 */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function utf8ToBytes(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = ((code - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        i++;
      }
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return Uint8Array.from(bytes);
}

export function sha256Hex(input) {
  const bytes = utf8ToBytes(String(input));
  const bitLen = BigInt(bytes.length) * 8n;
  const totalLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(totalLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const dv = new DataView(padded.buffer);
  dv.setUint32(totalLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  dv.setUint32(totalLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Canonical JSON serialization with sorted keys for deterministic hashing.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k]))
      .join(',') +
    '}'
  );
}

export function computePayloadSha256(payload) {
  return sha256Hex(canonicalJson(payload));
}

/**
 * Strict UTC ISO-8601 validation and epoch-ms conversion.
 */
export function parseUtcIso8601(ts) {
  if (typeof ts !== 'string' || !UTC_ISO8601_RE.test(ts)) {
    return null;
  }
  const ms = Date.parse(ts);
  if (!Number.isFinite(ms)) {
    return null;
  }
  const iso = new Date(ms).toISOString();
  // Reject impossible calendar rollovers (e.g., 2026-02-30T00:00:00Z -> 2026-03-02)
  if (!iso.startsWith(ts.slice(0, 19))) {
    return null;
  }
  return { iso, ms };
}

export function createInitialState() {
  return {
    processed_webhook_ids: {},
    processed_batch_ids: {},
    processed_payload_hashes: {},
    in_flight_locks: {},
    velocity_log: [],
    records: {},
    active_rules: {},
    deleted_record_ids: {},
  };
}

function cloneState(state) {
  const base = createInitialState();
  if (!state || typeof state !== 'object') {
    return base;
  }
  return JSON.parse(
    JSON.stringify({
      processed_webhook_ids: state.processed_webhook_ids || {},
      processed_batch_ids: state.processed_batch_ids || {},
      processed_payload_hashes: state.processed_payload_hashes || {},
      in_flight_locks: state.in_flight_locks || {},
      velocity_log: Array.isArray(state.velocity_log) ? state.velocity_log : [],
      records: state.records || {},
      active_rules: state.active_rules || {},
      deleted_record_ids: state.deleted_record_ids || {},
    }),
  );
}

function normalizeSource(rawSource) {
  if (typeof rawSource !== 'string') {
    return 'UNKNOWN_SOURCE';
  }
  const key = rawSource.trim().toUpperCase().replace(/[\s/-]+/g, '_');
  return SOURCE_ALIASES[key] || key || 'UNKNOWN_SOURCE';
}

function getSourceRank(sourceName, precedenceMap) {
  const canonical = normalizeSource(sourceName);
  const rank = precedenceMap[canonical];
  if (Number.isSafeInteger(rank) && rank >= 1) {
    return { source: canonical, rank, known: true };
  }
  return { source: canonical, rank: 99, known: false };
}

function normalizeValue(val) {
  if (val === null || val === undefined) {
    return '';
  }
  return String(val).trim();
}

function isBlankValue(val) {
  return normalizeValue(val) === '';
}

function isSentinelValue(val, sentinelSet) {
  if (val === null || val === undefined) {
    return true;
  }
  const norm = normalizeValue(val).toLowerCase();
  return sentinelSet.has(norm);
}

function resolveLiveFieldSource(record, fieldName) {
  // Priority 1: explicit per-field live_sources map
  if (record.live_sources && typeof record.live_sources[fieldName] === 'string') {
    return record.live_sources[fieldName];
  }
  // Priority 2: HubSpot propertiesWithHistory array (latest version is index 0 or max timestamp)
  if (
    record.properties_with_history &&
    Array.isArray(record.properties_with_history[fieldName]) &&
    record.properties_with_history[fieldName].length > 0
  ) {
    const versions = record.properties_with_history[fieldName];
    let latest = versions[0];
    let latestMs = parseUtcIso8601(latest?.timestamp)?.ms ?? -Infinity;
    for (let i = 1; i < versions.length; i++) {
      const vMs = parseUtcIso8601(versions[i]?.timestamp)?.ms ?? -Infinity;
      if (vMs > latestMs) {
        latest = versions[i];
        latestMs = vMs;
      }
    }
    if (latest && typeof latest.sourceType === 'string') {
      return latest.sourceType;
    }
  }
  return null;
}

function isRecordDeletedOrMissing(row, batchDeletedSet, stateDeletedMap) {
  if (!row || typeof row !== 'object') {
    return true;
  }
  if (row.deleted === true || row.record_exists === false) {
    return true;
  }
  if (row.crm_status === 404 || row.crm_status === 410) {
    return true;
  }
  if ('live_record' in row && row.live_record === null) {
    return true;
  }
  if (row.record_id && (batchDeletedSet.has(row.record_id) || Boolean(stateDeletedMap[row.record_id]))) {
    return true;
  }
  return false;
}

function markActiveRulesManualProtected(nextState, recordId, fieldName, eventIso) {
  const markedRuleIds = [];
  const activeRules = nextState.active_rules || {};
  for (const ruleId of Object.keys(activeRules)) {
    const rule = activeRules[ruleId];
    if (!rule || typeof rule !== 'object') {
      continue;
    }
    const members = rule.memberships || {};
    const memberKey = `${recordId}::${fieldName}`;
    if (members[memberKey] && members[memberKey].status !== 'SKIPPED_MANUAL_EDIT') {
      members[memberKey] = {
        ...members[memberKey],
        status: 'SKIPPED_MANUAL_EDIT',
        marked_at_utc: eventIso,
      };
      markedRuleIds.push(ruleId);
    } else if (members[recordId] && members[recordId].status !== 'SKIPPED_MANUAL_EDIT') {
      const targetFields = Array.isArray(rule.fields) ? rule.fields : [];
      if (targetFields.length === 0 || targetFields.includes(fieldName)) {
        members[recordId] = {
          ...members[recordId],
          status: 'SKIPPED_MANUAL_EDIT',
          protected_fields: Array.from(new Set([...(members[recordId].protected_fields || []), fieldName])),
          marked_at_utc: eventIso,
        };
        markedRuleIds.push(ruleId);
      }
    }
  }
  return markedRuleIds;
}

/**
 * Exact Piecewise Integer HubSpot Shadow-Staging Credit-Bleed & Clay Waste Calculator.
 *
 * Implements verified formulas from Section 3.1 (ZERO floating-point math):
 *   - HubSpot Workflow Actions:
 *       Tier 1 (1..10,000):        300 hc/action (3 credits/action)
 *       Tier 2 (10,001..55,000):   200 hc/action (2 credits/action)
 *       Tier 3 (55,001..100,000):   50 hc/action (50 credits / 100 actions)
 *       Tier 4 (100,001+):          10 hc/action (10 credits / 100 actions)
 *   - 1 HubSpot Credit = 1 USDc, billed in 10-credit pay-as-you-go increments.
 *   - Clay Re-Enrichment Waste:
 *       Data Credits: 5 USDc / Data Credit
 *       Actions:      51 USDc / 100 actions, 2 actions per duplicate row (lookup + update)
 *
 * @param {object} params
 * @returns {object} Exact integer USDc breakdown
 */
export function calculateHubSpotStagingBleedUsdc({
  recordsPerPortal = 0,
  actionsPerRecord = 3,
  freeCredits = 0,
  portals = 1,
  dupClayRows = 0,
  dataCreditsPerRow = 3,
} = {}) {
  const fields = {
    recordsPerPortal,
    actionsPerRecord,
    freeCredits,
    portals,
    dupClayRows,
    dataCreditsPerRow,
  };

  for (const [name, value] of Object.entries(fields)) {
    if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
      throw new RangeError(`INVALID_INTEGER_INPUT: ${name} must be a finite safe integer`);
    }
    if (value < 0) {
      throw new RangeError(`NEGATIVE_COUNT_REJECTED: ${name} must be >= 0 (received ${value})`);
    }
  }

  const warnings = [];
  if (recordsPerPortal === 0) {
    warnings.push('ZERO_RECORDS_PER_PORTAL');
  }
  if (actionsPerRecord === 0) {
    warnings.push('ZERO_ACTIONS_PER_RECORD');
  }
  if (portals === 0) {
    warnings.push('ZERO_PORTALS');
  }

  const nRec = BigInt(recordsPerPortal);
  const aRec = BigInt(actionsPerRecord);
  const kFree = BigInt(freeCredits);
  const nPortals = BigInt(portals);
  const rDup = BigInt(dupClayRows);
  const dRow = BigInt(dataCreditsPerRow);

  const aTot = nRec * aRec;

  const t1 = aTot < 10000n ? aTot : 10000n;
  const remAfterT1 = aTot > 10000n ? aTot - 10000n : 0n;
  const t2 = remAfterT1 < 45000n ? remAfterT1 : 45000n;
  const remAfterT2 = aTot > 55000n ? aTot - 55000n : 0n;
  const t3 = remAfterT2 < 45000n ? remAfterT2 : 45000n;
  const t4 = aTot > 100000n ? aTot - 100000n : 0n;

  // All arithmetic in exact integer hundredths-of-a-credit (1 credit = 100 hc)
  const creditsHc = t1 * 300n + t2 * 200n + t3 * 50n + t4 * 10n;
  const creditsUsed = (creditsHc + 99n) / 100n;
  const billableCredits = creditsUsed > kFree ? creditsUsed - kFree : 0n;

  // Billed in 10-credit increments at 1 USDc/credit
  const hsBleedPortalUsdc = ((billableCredits + 9n) / 10n) * 10n;
  const hsBleedAgencyUsdc = hsBleedPortalUsdc * nPortals;

  // Clay Re-Enrichment / Lookup Waste (exact integer USDc/mo)
  const clayDataCreditsUsdc = rDup * dRow * 5n;
  const clayActionsUsdc = (rDup * 2n * 51n + 99n) / 100n;
  const clayBleedUsdc = clayDataCreditsUsdc + clayActionsUsdc;

  const totalMonthlyBleedUsdc = hsBleedAgencyUsdc + clayBleedUsdc;

  const checkedOutputs = {
    actions_per_portal: aTot,
    t1_actions: t1,
    t2_actions: t2,
    t3_actions: t3,
    t4_actions: t4,
    credits_hc: creditsHc,
    credits_used: creditsUsed,
    billable_credits: billableCredits,
    hs_bleed_portal_usdc: hsBleedPortalUsdc,
    hs_bleed_agency_usdc: hsBleedAgencyUsdc,
    clay_data_credits_usdc: clayDataCreditsUsdc,
    clay_actions_usdc: clayActionsUsdc,
    clay_bleed_usdc: clayBleedUsdc,
    total_monthly_bleed_usdc: totalMonthlyBleedUsdc,
  };

  for (const [key, bigVal] of Object.entries(checkedOutputs)) {
    if (bigVal > MAX_SAFE_BIGINT) {
      throw new RangeError(`INTEGER_OVERFLOW: ${key} exceeds Number.MAX_SAFE_INTEGER`);
    }
  }

  return {
    unit: 'USDc',
    actions_per_portal: Number(aTot),
    tier_breakdown: {
      t1_actions: Number(t1),
      t2_actions: Number(t2),
      t3_actions: Number(t3),
      t4_actions: Number(t4),
    },
    credits_hc: Number(creditsHc),
    credits_used: Number(creditsUsed),
    billable_credits: Number(billableCredits),
    hs_bleed_portal_usdc: Number(hsBleedPortalUsdc),
    hs_bleed_agency_usdc: Number(hsBleedAgencyUsdc),
    clay_data_credits_usdc: Number(clayDataCreditsUsdc),
    clay_actions_usdc: Number(clayActionsUsdc),
    clay_bleed_usdc: Number(clayBleedUsdc),
    total_monthly_bleed_usdc: Number(totalMonthlyBleedUsdc),
    warnings,
  };
}

/**
 * Evaluate a CRM write batch against deterministic governance rules.
 * Pure & stateless: never mutates `batch`, `state`, or `policy`.
 *
 * @param {object} batch
 * @param {object} [state]
 * @param {object} [policy]
 * @returns {object} Evaluation envelope with diffs, allowed patches, deletedRecords, warnings, next_state
 */
export function evaluateWriteBatch(batch, state = createInitialState(), policy = {}) {
  const effectivePolicy = {
    ...DEFAULT_POLICY,
    ...(policy || {}),
    source_precedence: {
      ...DEFAULT_SOURCE_PRECEDENCE,
      ...((policy && policy.source_precedence) || {}),
    },
  };

  // Fail-closed dry_run: default true unless explicitly boolean false in batch or policy
  let dryRun = true;
  if (typeof batch?.dry_run === 'boolean') {
    dryRun = batch.dry_run;
  } else if (typeof policy?.dry_run === 'boolean') {
    dryRun = policy.dry_run;
  }

  const nextState = cloneState(state);
  const warnings = [];
  if (dryRun) {
    warnings.push('DRY_RUN_ACTIVE_NO_MUTATION');
  }

  if (!batch || typeof batch !== 'object') {
    return {
      engine_version: ENGINE_VERSION,
      dry_run: true,
      executed: false,
      batch_verdict: 'BLOCK_INVALID_PAYLOAD',
      pre_email_gate_allow: false,
      idempotent_replay: false,
      concurrent_duplicate_blocked: false,
      velocity_circuit_breaker_tripped: false,
      payload_sha256: computePayloadSha256(null),
      records: [],
      deletedRecords: [],
      allowed_writes_count: 0,
      blocked_fields_count: 0,
      allowed_fields_count: 0,
      warnings: [...warnings, 'INVALID_BATCH_PAYLOAD'],
      next_state: nextState,
    };
  }

  const parsedBatchTs = parseUtcIso8601(batch.event_ts_utc);
  if (!parsedBatchTs) {
    return {
      engine_version: ENGINE_VERSION,
      dry_run: dryRun,
      executed: false,
      batch_id: batch.batch_id || null,
      webhook_id: batch.webhook_id || null,
      event_ts_utc: batch.event_ts_utc || null,
      batch_verdict: 'BLOCK_INVALID_TIMESTAMP',
      pre_email_gate_allow: false,
      idempotent_replay: false,
      concurrent_duplicate_blocked: false,
      velocity_circuit_breaker_tripped: false,
      payload_sha256: computePayloadSha256(batch),
      records: [],
      deletedRecords: [],
      allowed_writes_count: 0,
      blocked_fields_count: 0,
      allowed_fields_count: 0,
      warnings: [...warnings, 'INVALID_OR_NON_UTC_TIMESTAMP'],
      next_state: nextState,
    };
  }

  const rawRecords = Array.isArray(batch.records) ? batch.records : [];
  const batchSourceInfo = getSourceRank(batch.source || 'N8N_MCP_AGENT', effectivePolicy.source_precedence);
  if (!batchSourceInfo.known) {
    warnings.push(`UNKNOWN_SOURCE_FAIL_CLOSED:${batchSourceInfo.source}`);
  }

  const canonicalHashInput = {
    source: batchSourceInfo.source,
    records: rawRecords.map((r) => ({
      record_id: r?.record_id ?? null,
      source: r?.source ? normalizeSource(r.source) : batchSourceInfo.source,
      live_fields: r?.live_fields || (r?.live_record && r.live_record.fields) || {},
      proposed_fields: r?.proposed_fields || {},
    })),
  };
  const payloadSha256 = computePayloadSha256(canonicalHashInput);

  // 1. Concurrent / In-Flight Execution Lock Check
  const lockKey = batch.execution_lock_key || batch.batch_id || batch.webhook_id || payloadSha256;
  const existingLock = nextState.in_flight_locks[lockKey];
  if (existingLock && existingLock.status === 'IN_PROGRESS') {
    const lockTs = parseUtcIso8601(existingLock.acquired_at_utc);
    const lockTtlMs = effectivePolicy.lock_ttl_seconds * 1000;
    const isActive = !lockTs || parsedBatchTs.ms - lockTs.ms < lockTtlMs;
    if (isActive) {
      return {
        engine_version: ENGINE_VERSION,
        dry_run: dryRun,
        executed: false,
        batch_id: batch.batch_id || null,
        webhook_id: batch.webhook_id || null,
        event_ts_utc: parsedBatchTs.iso,
        batch_verdict: 'BLOCK_CONCURRENT_DUPLICATE',
        pre_email_gate_allow: false,
        idempotent_replay: false,
        concurrent_duplicate_blocked: true,
        velocity_circuit_breaker_tripped: false,
        payload_sha256: payloadSha256,
        lock_key: lockKey,
        records: [],
        deletedRecords: [],
        allowed_writes_count: 0,
        blocked_fields_count: 0,
        allowed_fields_count: 0,
        warnings: [...warnings, 'CONCURRENT_EXECUTION_ALREADY_IN_FLIGHT'],
        next_state: nextState,
      };
    }
  }

  // 2. Idempotency Check (webhook_id / batch_id / payload_sha256)
  const dupWebhook = Boolean(batch.webhook_id && nextState.processed_webhook_ids[batch.webhook_id]);
  const dupBatchId = Boolean(batch.batch_id && nextState.processed_batch_ids[batch.batch_id]);
  const dupPayloadHash = Boolean(
    effectivePolicy.dedup_by_payload_hash &&
      batch.allow_payload_replay !== true &&
      nextState.processed_payload_hashes[payloadSha256],
  );

  if (dupWebhook || dupBatchId || dupPayloadHash) {
    const dupReason = dupWebhook
      ? 'DUPLICATE_WEBHOOK_ID'
      : dupBatchId
        ? 'DUPLICATE_BATCH_ID'
        : 'DUPLICATE_PAYLOAD_SHA256';
    return {
      engine_version: ENGINE_VERSION,
      dry_run: dryRun,
      executed: false,
      batch_id: batch.batch_id || null,
      webhook_id: batch.webhook_id || null,
      event_ts_utc: parsedBatchTs.iso,
      batch_verdict: 'DUPLICATE_EXECUTION_IGNORED',
      pre_email_gate_allow: false,
      idempotent_replay: true,
      idempotency_reason: dupReason,
      concurrent_duplicate_blocked: false,
      velocity_circuit_breaker_tripped: false,
      payload_sha256: payloadSha256,
      records: [],
      deletedRecords: [],
      allowed_writes_count: 0,
      blocked_fields_count: 0,
      allowed_fields_count: 0,
      warnings: [...warnings, `IDEMPOTENT_DUPLICATE_SUPPRESSED:${dupReason}`],
      next_state: nextState,
    };
  }

  if (rawRecords.length === 0) {
    return {
      engine_version: ENGINE_VERSION,
      dry_run: dryRun,
      executed: false,
      batch_id: batch.batch_id || null,
      webhook_id: batch.webhook_id || null,
      event_ts_utc: parsedBatchTs.iso,
      batch_verdict: 'SKIP_EMPTY_BATCH',
      pre_email_gate_allow: false,
      idempotent_replay: false,
      concurrent_duplicate_blocked: false,
      velocity_circuit_breaker_tripped: false,
      payload_sha256: payloadSha256,
      records: [],
      deletedRecords: [],
      allowed_writes_count: 0,
      blocked_fields_count: 0,
      allowed_fields_count: 0,
      warnings: [...warnings, 'EMPTY_BATCH_NO_RECORDS'],
      next_state: nextState,
    };
  }

  const sentinelSet = new Set(effectivePolicy.sentinel_values.map((s) => String(s).trim().toLowerCase()));
  const watchedSet = new Set(effectivePolicy.watched_fields);
  const monotonicSet = new Set(effectivePolicy.monotonic_fields);
  const batchDeletedSet = new Set(Array.isArray(batch.deleted_record_ids) ? batch.deleted_record_ids : []);

  const recordResults = [];
  const deletedRecords = [];

  let totalFieldsEvaluated = 0;
  let totalSentinelFields = 0;
  let totalAllowedFields = 0;
  let totalBlockedFields = 0;
  let proposedRecordWrites = 0;

  // Evaluate each record deterministically
  for (let idx = 0; idx < rawRecords.length; idx++) {
    const row = rawRecords[idx];
    const recordId = row?.record_id ? String(row.record_id) : `unknown_row_${idx}`;
    const objectType = row?.object_type || 'contact';

    // Edge Case #6: Missing / Deleted external CRM record
    if (isRecordDeletedOrMissing(row, batchDeletedSet, nextState.deleted_record_ids)) {
      deletedRecords.push({
        record_id: recordId,
        object_type: objectType,
        reason: 'EXTERNAL_CRM_RECORD_DELETED_OR_MISSING',
        http_status: Number.isSafeInteger(row?.crm_status) ? row.crm_status : 404,
        detected_at_utc: parsedBatchTs.iso,
      });
      if (!dryRun) {
        nextState.deleted_record_ids[recordId] = { detected_at_utc: parsedBatchTs.iso };
      }
      recordResults.push({
        record_id: recordId,
        object_type: objectType,
        verdict: 'SKIP_DELETED_RECORD',
        pre_email_gate_allow: false,
        would_allow_pre_email_gate: false,
        allowed_patch: {},
        allowed_field_count: 0,
        blocked_fields: [],
        field_diffs: [],
        manual_protected_rules: [],
        warnings: ['EXTERNAL_RECORD_DELETED_OR_MISSING'],
      });
      continue;
    }

    const rowTs = row.event_ts_utc ? parseUtcIso8601(row.event_ts_utc) : parsedBatchTs;
    if (!rowTs) {
      recordResults.push({
        record_id: recordId,
        object_type: objectType,
        verdict: 'BLOCK_INVALID_TIMESTAMP',
        pre_email_gate_allow: false,
        would_allow_pre_email_gate: false,
        allowed_patch: {},
        allowed_field_count: 0,
        blocked_fields: Object.keys(row.proposed_fields || {}),
        field_diffs: [],
        manual_protected_rules: [],
        warnings: ['INVALID_OR_NON_UTC_ROW_TIMESTAMP'],
      });
      continue;
    }

    const rowSourceInfo = row.source
      ? getSourceRank(row.source, effectivePolicy.source_precedence)
      : batchSourceInfo;

    const recordState = nextState.records[recordId] || {
      last_applied_fields: {},
      last_applied_sources: {},
      last_applied_at_utc: null,
      last_reverted_at_utc: null,
      manual_locked_fields: {},
    };

    const rowWarnings = [];
    if (!rowSourceInfo.known) {
      rowWarnings.push(`UNKNOWN_SOURCE_FAIL_CLOSED:${rowSourceInfo.source}`);
    }

    const liveFields = row.live_fields || (row.live_record && row.live_record.fields) || {};
    const proposedFields = row.proposed_fields || {};
    const proposedKeys = Object.keys(proposedFields);

    // Edge Case #2: Out-of-Order Stale Event Rejection
    const lastReverted = recordState.last_reverted_at_utc
      ? parseUtcIso8601(recordState.last_reverted_at_utc)
      : null;
    const lastApplied = recordState.last_applied_at_utc
      ? parseUtcIso8601(recordState.last_applied_at_utc)
      : null;

    if (lastReverted && rowTs.ms <= lastReverted.ms) {
      const diffs = proposedKeys.map((field) => ({
        field,
        old_value: normalizeValue(liveFields[field]),
        new_value: normalizeValue(proposedFields[field]),
        decision: 'BLOCK_STALE_EVENT',
        reason: `event_ts_utc (${rowTs.iso}) <= last_reverted_at_utc (${lastReverted.iso})`,
      }));
      totalFieldsEvaluated += proposedKeys.length;
      totalBlockedFields += proposedKeys.length;
      recordResults.push({
        record_id: recordId,
        object_type: objectType,
        source: rowSourceInfo.source,
        source_rank: rowSourceInfo.rank,
        verdict: 'BLOCK_STALE_EVENT',
        pre_email_gate_allow: false,
        would_allow_pre_email_gate: false,
        allowed_patch: {},
        allowed_field_count: 0,
        blocked_fields: proposedKeys,
        field_diffs: diffs,
        manual_protected_rules: [],
        warnings: [...rowWarnings, 'OUT_OF_ORDER_STALE_EVENT_AFTER_REVERT'],
      });
      continue;
    }

    if (lastApplied && rowTs.ms <= lastApplied.ms) {
      const diffs = proposedKeys.map((field) => ({
        field,
        old_value: normalizeValue(liveFields[field]),
        new_value: normalizeValue(proposedFields[field]),
        decision: 'BLOCK_STALE_EVENT',
        reason: `event_ts_utc (${rowTs.iso}) <= last_applied_at_utc (${lastApplied.iso})`,
      }));
      totalFieldsEvaluated += proposedKeys.length;
      totalBlockedFields += proposedKeys.length;
      recordResults.push({
        record_id: recordId,
        object_type: objectType,
        source: rowSourceInfo.source,
        source_rank: rowSourceInfo.rank,
        verdict: 'BLOCK_STALE_EVENT',
        pre_email_gate_allow: false,
        would_allow_pre_email_gate: false,
        allowed_patch: {},
        allowed_field_count: 0,
        blocked_fields: proposedKeys,
        field_diffs: diffs,
        manual_protected_rules: [],
        warnings: [...rowWarnings, 'OUT_OF_ORDER_STALE_EVENT_AFTER_APPLY'],
      });
      continue;
    }

    // Edge Case #1: Self-Echo Suppression (live_state === last_applied_state)
    const lastAppliedFields = recordState.last_applied_fields || {};
    const lastAppliedKeys = Object.keys(lastAppliedFields);
    const liveMatchesLastApplied =
      lastAppliedKeys.length > 0 &&
      lastAppliedKeys.every((k) => normalizeValue(liveFields[k]) === normalizeValue(lastAppliedFields[k]));
    const proposedMatchesLastApplied =
      proposedKeys.length > 0 &&
      proposedKeys.every(
        (k) =>
          k in lastAppliedFields &&
          normalizeValue(proposedFields[k]) === normalizeValue(lastAppliedFields[k]),
      );

    if (liveMatchesLastApplied && (proposedMatchesLastApplied || batch.is_webhook_echo === true || row.is_webhook_echo === true)) {
      const diffs = proposedKeys.map((field) => ({
        field,
        old_value: normalizeValue(liveFields[field]),
        new_value: normalizeValue(proposedFields[field]),
        decision: 'SKIP_SELF_ECHO',
        reason: 'live_state === last_applied_state (self-echo webhook suppressed)',
      }));
      recordResults.push({
        record_id: recordId,
        object_type: objectType,
        source: rowSourceInfo.source,
        source_rank: rowSourceInfo.rank,
        verdict: 'SKIP_SELF_ECHO',
        pre_email_gate_allow: false,
        would_allow_pre_email_gate: false,
        self_echo_suppressed: true,
        allowed_patch: {},
        allowed_field_count: 0,
        blocked_fields: [],
        field_diffs: diffs,
        manual_protected_rules: [],
        warnings: [...rowWarnings, 'SELF_ECHO_SUPPRESSED'],
      });
      continue;
    }

    // Edge Case #4: Partial Manual Edit Detection across ALL watched fields
    const detectedManualFields = new Set(Object.keys(recordState.manual_locked_fields || {}));
    const newlyMarkedRules = new Set();

    const allWatchedToInspect = new Set([...watchedSet, ...proposedKeys, ...Object.keys(liveFields)]);
    for (const wf of allWatchedToInspect) {
      const liveVal = normalizeValue(liveFields[wf]);
      const liveSrcRaw = resolveLiveFieldSource(row, wf);
      const liveSrc = liveSrcRaw ? normalizeSource(liveSrcRaw) : null;

      // Detection A: Explicit CRM_UI source on non-empty watched field
      if (liveSrc === 'CRM_UI' && !isBlankValue(liveVal)) {
        detectedManualFields.add(wf);
      }

      // Detection B: State-drift detection — live value diverged from our last applied value!
      if (wf in lastAppliedFields && normalizeValue(lastAppliedFields[wf]) !== liveVal) {
        if (!isBlankValue(liveVal)) {
          detectedManualFields.add(wf);
        }
      }
    }

    for (const mf of detectedManualFields) {
      if (!recordState.manual_locked_fields[mf]) {
        rowWarnings.push(`MANUAL_EDIT_LOCKED:${mf}`);
      }
      // Mark ALL active rule memberships as SKIPPED_MANUAL_EDIT before any cleanup/update
      const targetStateForRules = dryRun ? cloneState(nextState) : nextState;
      const marked = markActiveRulesManualProtected(targetStateForRules, recordId, mf, rowTs.iso);
      for (const rId of marked) {
        newlyMarkedRules.add(rId);
      }
      if (!dryRun) {
        recordState.manual_locked_fields[mf] = {
          locked_at_utc: rowTs.iso,
          live_value_snapshot: normalizeValue(liveFields[mf]),
        };
      }
    }

    // Per-field deterministic evaluation
    const fieldDiffs = [];
    const allowedPatch = {};
    const blockedFields = [];
    let allowCount = 0;
    let fillBlankCount = 0;
    let sentinelCount = 0;
    let skipUnchangedCount = 0;

    for (const field of proposedKeys) {
      totalFieldsEvaluated += 1;
      const rawNew = proposedFields[field];
      const oldVal = normalizeValue(liveFields[field]);
      const newVal = normalizeValue(rawNew);

      // Rule A: Sentinel / Empty Clobber Block
      if (isSentinelValue(rawNew, sentinelSet)) {
        sentinelCount += 1;
        totalSentinelFields += 1;
        totalBlockedFields += 1;
        blockedFields.push(field);
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'BLOCK_SENTINEL',
          reason: 'Rejected empty or sentinel placeholder payload',
        });
        continue;
      }

      // Rule B: Unchanged value (no-op)
      if (!isBlankValue(oldVal) && oldVal === newVal) {
        skipUnchangedCount += 1;
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'SKIP_UNCHANGED',
          reason: 'Live CRM value already equals proposed value',
        });
        continue;
      }

      // Rule C: Blank-Fill Allowance (safe write to empty field without shadow column)
      if (isBlankValue(oldVal)) {
        if (effectivePolicy.blank_fill_allowed) {
          fillBlankCount += 1;
          totalAllowedFields += 1;
          allowedPatch[field] = newVal;
          fieldDiffs.push({
            field,
            old_value: '',
            new_value: newVal,
            decision: 'ALLOW_FILL_BLANK',
            reason: `Target blank; safe direct write from ${rowSourceInfo.source} (rank ${rowSourceInfo.rank})`,
          });
        } else {
          totalBlockedFields += 1;
          blockedFields.push(field);
          fieldDiffs.push({
            field,
            old_value: '',
            new_value: newVal,
            decision: 'BLOCK_POLICY_BLANK_FILL_DISABLED',
            reason: 'Policy disallows blank-fill writes',
          });
        }
        continue;
      }

      // Rule D: Monotonic Lifecycle Stage Guard
      if (monotonicSet.has(field)) {
        const oldStageRank = LIFECYCLE_STAGE_ORDER[oldVal.toLowerCase()];
        const newStageRank = LIFECYCLE_STAGE_ORDER[newVal.toLowerCase()];
        if (Number.isSafeInteger(oldStageRank) && Number.isSafeInteger(newStageRank)) {
          if (newStageRank < oldStageRank) {
            if (!(rowSourceInfo.source === 'CRM_UI' && effectivePolicy.allow_crm_ui_lifecycle_downgrade)) {
              totalBlockedFields += 1;
              blockedFields.push(field);
              fieldDiffs.push({
                field,
                old_value: oldVal,
                new_value: newVal,
                decision: 'BLOCK_REGRESSION',
                reason: `Monotonic lifecycle guard blocked downgrade (${oldVal} [stage ${oldStageRank}] -> ${newVal} [stage ${newStageRank}])`,
              });
              continue;
            }
          }
        }
      }

      // Rule E: Human-Edit Manual Lock Protection (blocks all non-CRM_UI sources)
      if (detectedManualFields.has(field) && rowSourceInfo.source !== 'CRM_UI') {
        totalBlockedFields += 1;
        blockedFields.push(field);
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'BLOCK_PROTECTED',
          reason: `Protected CRM_UI / manual-edit lock on "${field}" blocked ${rowSourceInfo.source} (rank ${rowSourceInfo.rank})`,
        });
        continue;
      }

      // Rule F: 5-Tier Source-Precedence Matrix
      const explicitLiveSource =
        resolveLiveFieldSource(row, field) || recordState.last_applied_sources[field] || null;
      const liveSourceInfo = explicitLiveSource
        ? getSourceRank(explicitLiveSource, effectivePolicy.source_precedence)
        : { source: 'CRM_UI', rank: 1, known: true }; // Fail-closed: unknown populated origin treated as CRM_UI rank 1

      if (rowSourceInfo.rank < liveSourceInfo.rank) {
        // Strictly higher-authority source -> ALLOW
        allowCount += 1;
        totalAllowedFields += 1;
        allowedPatch[field] = newVal;
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'ALLOW',
          reason: `Higher precedence ${rowSourceInfo.source} (rank ${rowSourceInfo.rank}) > live ${liveSourceInfo.source} (rank ${liveSourceInfo.rank})`,
        });
      } else if (
        rowSourceInfo.rank === liveSourceInfo.rank &&
        (effectivePolicy.allow_same_rank_overwrite || rowSourceInfo.source === 'CRM_UI')
      ) {
        allowCount += 1;
        totalAllowedFields += 1;
        allowedPatch[field] = newVal;
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'ALLOW',
          reason: `Authorized same-rank update from ${rowSourceInfo.source} (rank ${rowSourceInfo.rank})`,
        });
      } else {
        totalBlockedFields += 1;
        blockedFields.push(field);
        fieldDiffs.push({
          field,
          old_value: oldVal,
          new_value: newVal,
          decision: 'BLOCK_PROTECTED',
          reason: `Insufficient precedence: ${rowSourceInfo.source} (rank ${rowSourceInfo.rank}) cannot overwrite ${liveSourceInfo.source} (rank ${liveSourceInfo.rank})`,
        });
      }
    }

    if (proposedKeys.length > 0 && sentinelCount === proposedKeys.length) {
      rowWarnings.push('ALL_FIELDS_SENTINEL_OR_EMPTY');
    }

    // Determine record verdict (strictly fail-closed)
    const allowedFieldKeys = Object.keys(allowedPatch);
    let recordVerdict = 'SKIP_NO_CHANGES';

    if (allowedFieldKeys.length > 0 && blockedFields.length === 0) {
      recordVerdict = allowCount === 0 && fillBlankCount > 0 ? 'ALLOW_FILL_BLANK' : 'ALLOW';
      proposedRecordWrites += 1;
    } else if (allowedFieldKeys.length > 0 && blockedFields.length > 0) {
      recordVerdict = 'PARTIAL_ALLOW';
      proposedRecordWrites += 1;
    } else if (blockedFields.length > 0) {
      // Dominant block reason from diffs
      const firstBlock = fieldDiffs.find((d) => d.decision.startsWith('BLOCK_'));
      recordVerdict = firstBlock ? firstBlock.decision : 'BLOCK_PROTECTED';
    } else if (skipUnchangedCount > 0) {
      recordVerdict = 'SKIP_UNCHANGED';
    }

    const wouldAllowPreEmailGate = recordVerdict === 'ALLOW' || recordVerdict === 'ALLOW_FILL_BLANK';
    const preEmailGateAllow = !dryRun && wouldAllowPreEmailGate;

    recordResults.push({
      record_id: recordId,
      object_type: objectType,
      source: rowSourceInfo.source,
      source_rank: rowSourceInfo.rank,
      verdict: recordVerdict,
      pre_email_gate_allow: preEmailGateAllow,
      would_allow_pre_email_gate: wouldAllowPreEmailGate,
      allowed_patch: allowedPatch,
      allowed_field_count: allowedFieldKeys.length,
      blocked_fields: blockedFields,
      field_diffs: fieldDiffs,
      manual_protected_fields: Array.from(detectedManualFields).sort(),
      manual_protected_rules: Array.from(newlyMarkedRules).sort(),
      warnings: rowWarnings,
    });

    // Stage next_state update for live execution (rolled back cleanly if velocity cap trips below)
    if (!dryRun && allowedFieldKeys.length > 0) {
      const updatedAppliedFields = { ...recordState.last_applied_fields };
      const updatedAppliedSources = { ...recordState.last_applied_sources };
      for (const f of allowedFieldKeys) {
        updatedAppliedFields[f] = allowedPatch[f];
        updatedAppliedSources[f] = rowSourceInfo.source;
        if (rowSourceInfo.source === 'CRM_UI') {
          recordState.manual_locked_fields[f] = {
            locked_at_utc: rowTs.iso,
            live_value_snapshot: allowedPatch[f],
          };
        }
      }
      nextState.records[recordId] = {
        ...recordState,
        last_applied_fields: updatedAppliedFields,
        last_applied_sources: updatedAppliedSources,
        last_applied_at_utc: rowTs.iso,
      };
    } else if (!dryRun && Object.keys(recordState.manual_locked_fields).length > 0) {
      nextState.records[recordId] = recordState;
    }
  }

  // 3. Bulk-Write Velocity Circuit Breaker (sliding UTC window)
  const windowMs = effectivePolicy.velocity_window_seconds * 1000;
  const activeVelocityLog = nextState.velocity_log.filter((entry) => {
    const t = parseUtcIso8601(entry?.ts_utc);
    return t && parsedBatchTs.ms - t.ms >= 0 && parsedBatchTs.ms - t.ms <= windowMs;
  });
  const recentWindowWrites = activeVelocityLog.reduce(
    (sum, entry) => sum + (Number.isSafeInteger(entry.write_count) ? entry.write_count : 0),
    0,
  );
  const maxWrites = effectivePolicy.max_writes_per_window;
  const velocityExceeded =
    rawRecords.length > effectivePolicy.max_batch_size ||
    recentWindowWrites + proposedRecordWrites > maxWrites;

  if (velocityExceeded) {
    // Fail-closed rollback: restore clean state without mutating records, zero all allowed_patch
    const rolledBackState = cloneState(state);
    const trippedRecords = recordResults.map((rec) => ({
      ...rec,
      would_have_verdict: rec.verdict,
      verdict: 'BLOCK_VELOCITY_CAP',
      pre_email_gate_allow: false,
      would_allow_pre_email_gate: false,
      allowed_patch: {},
      allowed_field_count: 0,
      warnings: [...rec.warnings, 'VELOCITY_CIRCUIT_BREAKER_TRIPPED'],
    }));
    warnings.push(
      `VELOCITY_CAP_EXCEEDED:window_writes=${recentWindowWrites},proposed_writes=${proposedRecordWrites},max_writes_per_window=${maxWrites}`,
    );
    return {
      engine_version: ENGINE_VERSION,
      dry_run: dryRun,
      executed: false,
      batch_id: batch.batch_id || null,
      webhook_id: batch.webhook_id || null,
      event_ts_utc: parsedBatchTs.iso,
      batch_verdict: 'BLOCK_VELOCITY_CAP_EXCEEDED',
      pre_email_gate_allow: false,
      idempotent_replay: false,
      concurrent_duplicate_blocked: false,
      velocity_circuit_breaker_tripped: true,
      velocity_metrics: {
        recent_window_writes: recentWindowWrites,
        proposed_writes: proposedRecordWrites,
        max_writes_per_window: maxWrites,
        velocity_window_seconds: effectivePolicy.velocity_window_seconds,
      },
      payload_sha256: payloadSha256,
      records: trippedRecords,
      deletedRecords,
      allowed_writes_count: 0,
      blocked_fields_count: totalFieldsEvaluated,
      allowed_fields_count: 0,
      warnings,
      next_state: rolledBackState,
    };
  }

  // 4. Aggregate Warnings (100% integer math — zero floats)
  if (deletedRecords.length > 0) {
    warnings.push(`DELETED_RECORDS_DETECTED:${deletedRecords.length}`);
  }
  if (totalFieldsEvaluated > 0 && totalSentinelFields === totalFieldsEvaluated) {
    warnings.push('ALL_FIELDS_SENTINEL_OR_EMPTY');
  }
  if (
    totalFieldsEvaluated > 0 &&
    totalBlockedFields * 100 > totalFieldsEvaluated * effectivePolicy.high_block_rate_threshold_pct
  ) {
    warnings.push('HIGH_BLOCK_RATE_WARNING');
  }

  // 5. Commit Idempotency & Velocity Log on Live Execution (dry_run === false)
  if (!dryRun) {
    if (batch.webhook_id) {
      nextState.processed_webhook_ids[batch.webhook_id] = {
        processed_at_utc: parsedBatchTs.iso,
        payload_sha256: payloadSha256,
      };
    }
    if (batch.batch_id) {
      nextState.processed_batch_ids[batch.batch_id] = {
        processed_at_utc: parsedBatchTs.iso,
        payload_sha256: payloadSha256,
      };
    }
    nextState.processed_payload_hashes[payloadSha256] = {
      processed_at_utc: parsedBatchTs.iso,
      webhook_id: batch.webhook_id || null,
    };
    if (proposedRecordWrites > 0) {
      activeVelocityLog.push({
        ts_utc: parsedBatchTs.iso,
        write_count: proposedRecordWrites,
      });
    }
    nextState.velocity_log = activeVelocityLog;
  }

  // 6. Determine Batch Verdict & Top-Level Fail-Closed Gate
  const nonDeleted = recordResults.filter((r) => r.verdict !== 'SKIP_DELETED_RECORD');
  const allCleanAllow =
    nonDeleted.length > 0 &&
    deletedRecords.length === 0 &&
    nonDeleted.every((r) => r.verdict === 'ALLOW' || r.verdict === 'ALLOW_FILL_BLANK');

  let batchVerdict = 'DRY_RUN_PREVIEW';
  if (!dryRun) {
    if (allCleanAllow) {
      batchVerdict = nonDeleted.every((r) => r.verdict === 'ALLOW_FILL_BLANK')
        ? 'ALLOW_FILL_BLANK'
        : 'ALLOW';
    } else if (proposedRecordWrites > 0) {
      batchVerdict = deletedRecords.length > 0 ? 'PARTIAL_ALLOW_WITH_DELETED_RECORDS' : 'PARTIAL_ALLOW';
    } else if (nonDeleted.length > 0 && nonDeleted.every((r) => r.verdict === 'SKIP_SELF_ECHO')) {
      batchVerdict = 'SKIP_SELF_ECHO';
    } else if (nonDeleted.length > 0 && nonDeleted.every((r) => r.verdict === 'BLOCK_STALE_EVENT')) {
      batchVerdict = 'BLOCK_STALE_EVENT';
    } else if (nonDeleted.length === 0 && deletedRecords.length > 0) {
      batchVerdict = 'SKIP_ALL_DELETED_RECORDS';
    } else {
      batchVerdict = 'BLOCKED';
    }
  }

  const topPreEmailGateAllow =
    !dryRun && (batchVerdict === 'ALLOW' || batchVerdict === 'ALLOW_FILL_BLANK');

  return {
    engine_version: ENGINE_VERSION,
    dry_run: dryRun,
    executed: !dryRun,
    batch_id: batch.batch_id || null,
    webhook_id: batch.webhook_id || null,
    event_ts_utc: parsedBatchTs.iso,
    batch_verdict: batchVerdict,
    pre_email_gate_allow: topPreEmailGateAllow,
    idempotent_replay: false,
    concurrent_duplicate_blocked: false,
    velocity_circuit_breaker_tripped: false,
    velocity_metrics: {
      recent_window_writes: recentWindowWrites,
      proposed_writes: proposedRecordWrites,
      max_writes_per_window: maxWrites,
      velocity_window_seconds: effectivePolicy.velocity_window_seconds,
    },
    payload_sha256: payloadSha256,
    records: recordResults,
    deletedRecords,
    allowed_writes_count: proposedRecordWrites,
    allowed_fields_count: totalAllowedFields,
    blocked_fields_count: totalBlockedFields,
    warnings,
    next_state: nextState,
  };
}
