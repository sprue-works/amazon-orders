import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_SCHEMA_DIR = join(__dirname, "..", "..", "schemas");

export const SUPPORTED_VERSION = 1;
export const ISO_4217_CURRENCIES = new Set(Intl.supportedValuesOf("currency"));

/**
 * Create an error entry with a stable machine-readable code.
 */
function makeError(code, message, details = {}) {
  return { code, message, ...details };
}

/**
 * Strictly parse a single JSON value, rejecting malformed syntax and duplicate
 * object member names at any nesting depth (RFC 8259).
 *
 * Returns { ok: true, value } or { ok: false, error }.
 */
export function parseJsonStrict(text) {
  if (typeof text !== "string") {
    return {
      ok: false,
      error: makeError("malformed_json", "Expected UTF-8 string input")
    };
  }
  if (text.length === 0) {
    return {
      ok: false,
      error: makeError("malformed_json", "Empty JSON input")
    };
  }

  // First let JSON.parse verify full RFC 8259 syntax and produce the native value.
  let value;
  try {
    value = JSON.parse(text);
  } catch (err) {
    return {
      ok: false,
      error: makeError("malformed_json", `Invalid JSON syntax: ${err.message}`)
    };
  }

  // Now walk the validated JSON token stream to reject duplicate member names
  // (including escape-equivalent names like "a" and "\u0061") at every depth.
  const dup = findDuplicateJsonKey(text);
  if (dup) {
    return {
      ok: false,
      error: makeError(
        "duplicate_key",
        `Duplicate JSON object member ${JSON.stringify(dup.key)} at ${dup.path}`,
        { key: dup.key, path: dup.path }
      )
    };
  }

  return { ok: true, value };
}

/**
 * Walk syntactically valid RFC 8259 JSON text and return the first duplicate
 * object member encountered, or null if all objects have unique keys.
 */
function findDuplicateJsonKey(text) {
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function readString() {
    const start = pos;
    pos += 1; // opening quote
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x5c) {
        pos += 2; // backslash + escaped char
      } else if (c === 0x22) {
        pos += 1; // closing quote
        return JSON.parse(text.slice(start, pos));
      } else {
        pos += 1;
      }
    }
    throw new SyntaxError("Unterminated string");
  }

  function skipPrimitive() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (
        c === 0x20 ||
        c === 0x09 ||
        c === 0x0a ||
        c === 0x0d ||
        c === 0x2c ||
        c === 0x5d ||
        c === 0x7d
      ) {
        break;
      }
      pos += 1;
    }
  }

  function walkValue(path) {
    skipWs();
    const ch = text[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const seen = new Set();
      if (text[pos] === "}") {
        pos += 1;
        return null;
      }
      while (pos < len) {
        skipWs();
        const key = readString();
        const childPath = `${path}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`;
        if (seen.has(key)) {
          return { key, path: childPath };
        }
        seen.add(key);
        skipWs();
        pos += 1; // ':'
        const nested = walkValue(childPath);
        if (nested) return nested;
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "}") {
          pos += 1;
          return null;
        }
      }
      return null;
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      if (text[pos] === "]") {
        pos += 1;
        return null;
      }
      let idx = 0;
      while (pos < len) {
        const nested = walkValue(`${path}/${idx}`);
        if (nested) return nested;
        idx += 1;
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "]") {
          pos += 1;
          return null;
        }
      }
      return null;
    }
    if (ch === '"') {
      readString();
      return null;
    }
    skipPrimitive();
    return null;
  }

  return walkValue("");
}

/**
 * Decode UTF-8 bytes strictly, rejecting invalid byte sequences and UTF-8 BOM.
 */
export function decodeUtf8Strict(input) {
  if (typeof input === "string") {
    if (input.startsWith("\uFEFF")) {
      return {
        ok: false,
        error: makeError("utf8_bom", "UTF-8 BOM is not permitted on JSON Lines channel")
      };
    }
    return { ok: true, text: input };
  }
  if (input instanceof Uint8Array || Buffer.isBuffer(input)) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (
      bytes.length >= 3 &&
      bytes[0] === 0xef &&
      bytes[1] === 0xbb &&
      bytes[2] === 0xbf
    ) {
      return {
        ok: false,
        error: makeError("utf8_bom", "UTF-8 BOM is not permitted on JSON Lines channel")
      };
    }
    try {
      const decoder = new TextDecoder("utf-8", { fatal: true });
      return { ok: true, text: decoder.decode(bytes) };
    } catch (err) {
      return {
        ok: false,
        error: makeError("invalid_utf8", `Invalid UTF-8 byte sequence: ${err.message}`)
      };
    }
  }
  return {
    ok: false,
    error: makeError("invalid_input", "Expected string or Uint8Array/Buffer")
  };
}

/**
 * Parse a UTF-8 JSON Lines stream according to v1 framing rules:
 * - Valid UTF-8 with no BOM
 * - Every record terminated with LF (\n); reject CRLF and unterminated partial final records
 * - Reject blank lines
 * - One JSON object per line with unique member names
 */
export function parseJsonLinesStrict(input) {
  const decoded = decodeUtf8Strict(input);
  if (!decoded.ok) {
    return { ok: false, records: [], errors: [decoded.error] };
  }
  const text = decoded.text;
  if (text.length === 0) {
    return { ok: true, records: [], errors: [] };
  }

  const errors = [];
  if (!text.endsWith("\n")) {
    errors.push(
      makeError(
        "partial_final_record",
        "JSON Lines stream must terminate every record with LF (\\n)"
      )
    );
    return { ok: false, records: [], errors };
  }

  // Drop the single trailing empty element produced by the terminating LF.
  const rawLines = text.slice(0, -1).split("\n");
  const records = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNumber = i + 1;
    const rawLine = rawLines[i];

    if (rawLine.includes("\r")) {
      errors.push(
        makeError(
          "crlf_line_ending",
          `Line ${lineNumber}: writers must terminate records with LF and omit raw CR characters`,
          { line: lineNumber }
        )
      );
      return { ok: false, records, errors };
    }

    if (rawLine.trim().length === 0) {
      errors.push(
        makeError("blank_line", `Line ${lineNumber}: blank lines are not permitted`, {
          line: lineNumber
        })
      );
      return { ok: false, records, errors };
    }

    const parsed = parseJsonStrict(rawLine);
    if (!parsed.ok) {
      errors.push({ ...parsed.error, line: lineNumber });
      return { ok: false, records, errors };
    }

    if (
      parsed.value === null ||
      typeof parsed.value !== "object" ||
      Array.isArray(parsed.value)
    ) {
      errors.push(
        makeError(
          "non_object_line",
          `Line ${lineNumber}: each JSON Lines record must be a JSON object`,
          { line: lineNumber }
        )
      );
      return { ok: false, records, errors };
    }

    records.push({ line: lineNumber, record: parsed.value });
  }

  return { ok: true, records, errors: [] };
}

/**
 * Canonical JSON serialization that ignores object key ordering while
 * preserving array order and exact string representations.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map(
    (k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`
  );
  return `{${entries.join(",")}}`;
}

/**
 * Check ISO 4217 currency membership across all currency fields of a record.
 */
function collectCurrencyErrors(record, currencies) {
  const errors = [];
  const check = (code, path) => {
    if (typeof code === "string" && !currencies.has(code)) {
      errors.push(
        makeError(
          "unknown_currency",
          `Unrecognized ISO 4217 currency ${JSON.stringify(code)} at ${path}`,
          { path, currency: code }
        )
      );
    }
  };

  if (!record || typeof record !== "object" || record.data === null || typeof record.data !== "object") {
    return errors;
  }

  const data = record.data;
  if (record.kind === "order") {
    check(data.currency, "/data/currency");
    if (Array.isArray(data.lines)) {
      data.lines.forEach((line, i) => {
        if (line?.unit_price) check(line.unit_price.currency, `/data/lines/${i}/unit_price/currency`);
        if (line?.extended_price) check(line.extended_price.currency, `/data/lines/${i}/extended_price/currency`);
      });
    }
    if (Array.isArray(data.adjustments)) {
      data.adjustments.forEach((adj, i) => {
        if (adj?.amount) check(adj.amount.currency, `/data/adjustments/${i}/amount/currency`);
      });
    }
    if (Array.isArray(data.planned_tenders)) {
      data.planned_tenders.forEach((pt, i) => {
        if (pt?.amount) check(pt.amount.currency, `/data/planned_tenders/${i}/amount/currency`);
      });
    }
    if (Array.isArray(data.totals)) {
      data.totals.forEach((tot, i) => {
        if (tot?.value) check(tot.value.currency, `/data/totals/${i}/value/currency`);
      });
    }
  } else if (record.kind === "charge" || record.kind === "refund") {
    if (data.amount) check(data.amount.currency, "/data/amount/currency");
    const links = data.links;
    if (links && typeof links === "object") {
      for (const section of ["orders", "lines", "delivery_groups", "charges"]) {
        if (Array.isArray(links[section])) {
          links[section].forEach((lnk, i) => {
            if (lnk?.amount) {
              check(lnk.amount.currency, `/data/links/${section}/${i}/amount/currency`);
            }
          });
        }
      }
    }
  }

  return errors;
}

/**
 * Semantic checks on a single record beyond JSON Schema:
 * - ISO 4217 currency membership
 * - Local line, delivery_group, and planned_tender ID uniqueness
 * - cancelled_quantity <= quantity when both are known
 * - Same-snapshot local references (delivery group lines, adjustment refs,
 *   group-scoped total delivery_group_id, applied_tender_ids)
 * - Optional section coverage consistency (delivery_groups, adjustments, totals)
 */
export function validateRecordSemantics(record, options = {}) {
  const currencies = options.currencies ?? ISO_4217_CURRENCIES;
  const errors = [];

  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return [makeError("invalid_record", "Record must be a JSON object")];
  }

  if (record.v !== SUPPORTED_VERSION) {
    errors.push(
      makeError(
        "unsupported_version",
        `Unsupported contract version ${JSON.stringify(record.v)}; expected ${SUPPORTED_VERSION}`,
        { version: record.v }
      )
    );
    return errors;
  }

  errors.push(...collectCurrencyErrors(record, currencies));

  if (record.kind !== "order" || record.data === null || typeof record.data !== "object") {
    return errors;
  }

  const data = record.data;

  // 1. Local line ID uniqueness and cancelled_quantity <= quantity.
  const lineIds = new Set();
  if (Array.isArray(data.lines)) {
    data.lines.forEach((line, i) => {
      if (line && typeof line.id === "string") {
        if (lineIds.has(line.id)) {
          errors.push(
            makeError(
              "duplicate_line_id",
              `Duplicate line id ${JSON.stringify(line.id)} at /data/lines/${i}`,
              { path: `/data/lines/${i}/id`, id: line.id }
            )
          );
        }
        lineIds.add(line.id);
      }
      if (
        typeof line?.quantity === "number" &&
        typeof line?.cancelled_quantity === "number" &&
        line.cancelled_quantity > line.quantity
      ) {
        errors.push(
          makeError(
            "cancelled_exceeds_ordered",
            `cancelled_quantity (${line.cancelled_quantity}) exceeds ordered quantity (${line.quantity}) at /data/lines/${i}`,
            { path: `/data/lines/${i}/cancelled_quantity`, line_id: line.id }
          )
        );
      }
    });
  }

  // 2. Local delivery_group ID uniqueness.
  const groupIds = new Set();
  if (Array.isArray(data.delivery_groups)) {
    data.delivery_groups.forEach((group, i) => {
      if (group && typeof group.id === "string") {
        if (groupIds.has(group.id)) {
          errors.push(
            makeError(
              "duplicate_delivery_group_id",
              `Duplicate delivery_group id ${JSON.stringify(group.id)} at /data/delivery_groups/${i}`,
              { path: `/data/delivery_groups/${i}/id`, id: group.id }
            )
          );
        }
        groupIds.add(group.id);
      }
    });
  }

  // 3. Local planned_tender ID uniqueness.
  const plannedTenderIds = new Set();
  if (Array.isArray(data.planned_tenders)) {
    data.planned_tenders.forEach((pt, i) => {
      if (pt && typeof pt.id === "string") {
        if (plannedTenderIds.has(pt.id)) {
          errors.push(
            makeError(
              "duplicate_planned_tender_id",
              `Duplicate planned_tender id ${JSON.stringify(pt.id)} at /data/planned_tenders/${i}`,
              { path: `/data/planned_tenders/${i}/id`, id: pt.id }
            )
          );
        }
        plannedTenderIds.add(pt.id);
      }
    });
  }

  // 4. Same-snapshot references in delivery_groups[].lines[].
  if (Array.isArray(data.delivery_groups)) {
    data.delivery_groups.forEach((group, gi) => {
      if (Array.isArray(group?.lines)) {
        group.lines.forEach((gl, li) => {
          if (typeof gl?.line_id === "string" && !lineIds.has(gl.line_id)) {
            errors.push(
              makeError(
                "unknown_line_ref",
                `delivery_groups[${gi}].lines[${li}] references unknown line_id ${JSON.stringify(gl.line_id)}`,
                { path: `/data/delivery_groups/${gi}/lines/${li}/line_id`, line_id: gl.line_id }
              )
            );
          }
        });
      }
    });
  }

  // 5. Same-snapshot references in adjustments[].
  if (Array.isArray(data.adjustments)) {
    data.adjustments.forEach((adj, i) => {
      if (adj?.line_id !== undefined && !lineIds.has(adj.line_id)) {
        errors.push(
          makeError(
            "unknown_line_ref",
            `adjustments[${i}] references unknown line_id ${JSON.stringify(adj.line_id)}`,
            { path: `/data/adjustments/${i}/line_id`, line_id: adj.line_id }
          )
        );
      }
      if (adj?.delivery_group_id !== undefined && !groupIds.has(adj.delivery_group_id)) {
        errors.push(
          makeError(
            "unknown_delivery_group_ref",
            `adjustments[${i}] references unknown delivery_group_id ${JSON.stringify(adj.delivery_group_id)}`,
            { path: `/data/adjustments/${i}/delivery_group_id`, delivery_group_id: adj.delivery_group_id }
          )
        );
      }
    });
  }

  // 6. Same-snapshot references in totals[].
  if (Array.isArray(data.totals)) {
    data.totals.forEach((tot, i) => {
      if (tot?.scope === "delivery_group" && !groupIds.has(tot.delivery_group_id)) {
        errors.push(
          makeError(
            "unknown_delivery_group_ref",
            `totals[${i}] references unknown delivery_group_id ${JSON.stringify(tot.delivery_group_id)}`,
            { path: `/data/totals/${i}/delivery_group_id`, delivery_group_id: tot.delivery_group_id }
          )
        );
      }
      if (Array.isArray(tot?.applied_tender_ids)) {
        tot.applied_tender_ids.forEach((tid, ti) => {
          if (!plannedTenderIds.has(tid)) {
            errors.push(
              makeError(
                "unknown_planned_tender_ref",
                `totals[${i}].applied_tender_ids[${ti}] references unknown planned_tender id ${JSON.stringify(tid)}`,
                { path: `/data/totals/${i}/applied_tender_ids/${ti}`, tender_id: tid }
              )
            );
          }
        });
      }
    });
  }

  // 7. Optional section coverage consistency (mirrors schema allOf for lines and planned_tenders).
  if (data.coverage && typeof data.coverage === "object") {
    for (const section of ["delivery_groups", "adjustments", "totals"]) {
      const cov = data.coverage[section];
      if (!cov || typeof cov !== "object") continue;
      if (data[section] === null && cov.state !== "unknown") {
        errors.push(
          makeError(
            "coverage_mismatch",
            `coverage.${section}.state must be "unknown" when ${section} is null`,
            { path: `/data/coverage/${section}/state`, section }
          )
        );
      } else if (Array.isArray(data[section]) && cov.state === "unknown") {
        errors.push(
          makeError(
            "coverage_mismatch",
            `coverage.${section}.state must be "partial" or "complete" when ${section} is an array`,
            { path: `/data/coverage/${section}/state`, section }
          )
        );
      }
    }
  }

  return errors;
}

/**
 * Compile both Draft 2020-12 schemas in strict mode with format assertions
 * enabled and return validation helpers for records, stream-info, and streams.
 */
export function createContractValidator(options = {}) {
  const schemaDir = options.schemaDir ?? DEFAULT_SCHEMA_DIR;
  const ordersSchemaPath = join(schemaDir, "orders-v1.schema.json");
  const streamInfoSchemaPath = join(schemaDir, "stream-info-v1.schema.json");

  const ordersSchema = JSON.parse(readFileSync(ordersSchemaPath, "utf8"));
  const streamInfoSchema = JSON.parse(readFileSync(streamInfoSchemaPath, "utf8"));

  const ajv = new Ajv2020({
    strict: true,
    allErrors: true,
    validateFormats: true
  });
  addFormats(ajv);

  const validateOrdersFn = ajv.compile(ordersSchema);
  const validateStreamInfoFn = ajv.compile(streamInfoSchema);

  function validateRecordSchema(record) {
    const ok = validateOrdersFn(record);
    if (ok) {
      return { ok: true, errors: [] };
    }
    const errors = (validateOrdersFn.errors ?? []).map((e) =>
      makeError(
        record?.v !== undefined && record.v !== SUPPORTED_VERSION && e.instancePath === "/v"
          ? "unsupported_version"
          : "schema_validation_failed",
        `${e.instancePath || "/"}: ${e.message}`,
        { keyword: e.keyword, instancePath: e.instancePath, schemaPath: e.schemaPath }
      )
    );
    return { ok: false, errors };
  }

  function validateStreamInfoSchema(info) {
    const ok = validateStreamInfoFn(info);
    if (ok) {
      return { ok: true, errors: [] };
    }
    const errors = (validateStreamInfoFn.errors ?? []).map((e) =>
      makeError(
        info?.v !== undefined && info.v !== SUPPORTED_VERSION && e.instancePath === "/v"
          ? "unsupported_version"
          : "schema_validation_failed",
        `${e.instancePath || "/"}: ${e.message}`,
        { keyword: e.keyword, instancePath: e.instancePath, schemaPath: e.schemaPath }
      )
    );
    return { ok: false, errors };
  }

  function validateRecord(record, semanticOptions = {}) {
    const schemaResult = validateRecordSchema(record);
    if (!schemaResult.ok) {
      return schemaResult;
    }
    const semanticErrors = validateRecordSemantics(record, semanticOptions);
    if (semanticErrors.length > 0) {
      return { ok: false, errors: semanticErrors };
    }
    return { ok: true, errors: [] };
  }

  function validateStreamInfo(info, identityOptions = {}) {
    const schemaResult = validateStreamInfoSchema(info);
    if (!schemaResult.ok) {
      return schemaResult;
    }
    const errors = [];
    if (
      identityOptions.expectSource !== undefined &&
      info.source !== identityOptions.expectSource
    ) {
      errors.push(
        makeError(
          "source_mismatch",
          `stream-info source ${JSON.stringify(info.source)} does not match expected ${JSON.stringify(identityOptions.expectSource)}`,
          { actual: info.source, expected: identityOptions.expectSource }
        )
      );
    }
    if (
      identityOptions.expectStoreId !== undefined &&
      info.store_id !== identityOptions.expectStoreId
    ) {
      errors.push(
        makeError(
          "store_id_mismatch",
          `stream-info store_id ${JSON.stringify(info.store_id)} does not match expected ${JSON.stringify(identityOptions.expectStoreId)}`,
          { actual: info.store_id, expected: identityOptions.expectStoreId }
        )
      );
    }
    if (identityOptions.afterSeq !== undefined) {
      const cursor = identityOptions.afterSeq;
      if (!Number.isSafeInteger(cursor) || cursor < 0) {
        errors.push(
          makeError(
            "invalid_cursor",
            `Cursor after_seq must be a non-negative safe integer; got ${JSON.stringify(cursor)}`,
            { after_seq: cursor }
          )
        );
      } else if (cursor > info.high_water) {
        errors.push(
          makeError(
            "future_cursor",
            `Cursor after_seq (${cursor}) exceeds stream high_water (${info.high_water})`,
            { after_seq: cursor, high_water: info.high_water }
          )
        );
      } else if (
        identityOptions.minAvailableSeq !== undefined &&
        cursor > 0 &&
        cursor < identityOptions.minAvailableSeq - 1
      ) {
        errors.push(
          makeError(
            "expired_cursor",
            `Cursor after_seq (${cursor}) is older than retained stream history (min_available_seq=${identityOptions.minAvailableSeq})`,
            { after_seq: cursor, min_available_seq: identityOptions.minAvailableSeq }
          )
        );
      }
    }
    return errors.length === 0 ? { ok: true, errors: [] } : { ok: false, errors };
  }

  /**
   * Stateful consumer/stream validator enforcing sequence ordering, immutable
   * replay, per-entity revision monotonicity, explicit restoration after
   * tombstones, stream identity checks, and cross-record link inspection.
   */
  function createStreamSession(sessionOptions = {}) {
    const streams = new Map();
    const expectSource = sessionOptions.expectSource;
    const expectStoreId = sessionOptions.expectStoreId;
    const streamInfo = sessionOptions.streamInfo;
    const afterSeq = sessionOptions.afterSeq;
    const currencies = sessionOptions.currencies ?? ISO_4217_CURRENCIES;

    function getStreamState(source, storeId) {
      const key = JSON.stringify([source, storeId]);
      let state = streams.get(key);
      if (!state) {
        state = {
          source,
          store_id: storeId,
          maxSeq: 0,
          bySeq: new Map(),
          entities: new Map()
        };
        streams.set(key, state);
      }
      return state;
    }

    function getEntityState(stream, kind, id) {
      const key = JSON.stringify([kind, id]);
      let entity = stream.entities.get(key);
      if (!entity) {
        entity = {
          kind,
          id,
          maxRev: 0,
          byRev: new Map(),
          latestRetracted: false,
          latestRecord: null
        };
        stream.entities.set(key, entity);
      }
      return entity;
    }

    function ingest(record, meta = {}) {
      // 1. Validate schema & single-record semantics before mutating state.
      const single = validateRecord(record, { currencies });
      if (!single.ok) {
        return {
          ok: false,
          status: "rejected",
          errors: single.errors.map((e) => (meta.line ? { ...e, line: meta.line } : e))
        };
      }

      // 2. Enforce stream identity & high-water bounds when specified.
      const expectedSource = expectSource ?? streamInfo?.source;
      const expectedStoreId = expectStoreId ?? streamInfo?.store_id;
      if (expectedSource !== undefined && record.source !== expectedSource) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "source_mismatch",
              `Record source ${JSON.stringify(record.source)} does not match expected ${JSON.stringify(expectedSource)}`,
              { actual: record.source, expected: expectedSource, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }
      if (expectedStoreId !== undefined && record.store_id !== expectedStoreId) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "store_id_mismatch",
              `Record store_id ${JSON.stringify(record.store_id)} does not match expected ${JSON.stringify(expectedStoreId)}`,
              { actual: record.store_id, expected: expectedStoreId, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }
      if (streamInfo !== undefined && record.seq > streamInfo.high_water) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "seq_exceeds_high_water",
              `Record seq (${record.seq}) exceeds stream-info high_water (${streamInfo.high_water})`,
              { seq: record.seq, high_water: streamInfo.high_water, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }
      if (afterSeq !== undefined && record.seq <= afterSeq) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "seq_not_after_cursor",
              `Record seq (${record.seq}) is not strictly greater than cursor after_seq (${afterSeq})`,
              { seq: record.seq, after_seq: afterSeq, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }

      const stream = getStreamState(record.source, record.store_id);
      const entity = getEntityState(stream, record.kind, record.id);
      const canonical = canonicalJson(record);
      const withoutSeqObj = { ...record };
      delete withoutSeqObj.seq;
      const canonicalWithoutSeq = canonicalJson(withoutSeqObj);

      // 3. Check sequence replay & strict monotonicity.
      if (stream.bySeq.has(record.seq)) {
        const existingCanonical = stream.bySeq.get(record.seq);
        if (existingCanonical === canonical) {
          return { ok: true, status: "noop", errors: [] };
        }
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "conflicting_seq",
              `Conflicting record content for existing (${record.source}, ${record.store_id}, seq=${record.seq})`,
              { seq: record.seq, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }

      if (record.seq <= stream.maxSeq) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "out_of_order_seq",
              `Unseen seq ${record.seq} arrived after max seq ${stream.maxSeq} in stream (${record.source}, ${record.store_id})`,
              { seq: record.seq, max_seq: stream.maxSeq, ...(meta.line ? { line: meta.line } : {}) }
            )
          ]
        };
      }

      // 4. Check entity revision replay, strict monotonicity, and explicit restoration.
      if (entity.byRev.has(record.rev)) {
        const existingRev = entity.byRev.get(record.rev);
        const code =
          existingRev.canonicalWithoutSeq === canonicalWithoutSeq
            ? "duplicate_rev_new_seq"
            : "conflicting_rev";
        const msg =
          code === "duplicate_rev_new_seq"
            ? `Entity (${record.kind}, ${record.id}) rev ${record.rev} already assigned to seq ${existingRev.seq}; cannot assign to seq ${record.seq}`
            : `Conflicting content for entity (${record.kind}, ${record.id}) rev ${record.rev}`;
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(code, msg, {
              kind: record.kind,
              id: record.id,
              rev: record.rev,
              existing_seq: existingRev.seq,
              seq: record.seq,
              ...(meta.line ? { line: meta.line } : {})
            })
          ]
        };
      }

      if (record.rev <= entity.maxRev) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "stale_rev",
              `Entity (${record.kind}, ${record.id}) rev ${record.rev} is not greater than latest rev ${entity.maxRev}`,
              {
                kind: record.kind,
                id: record.id,
                rev: record.rev,
                max_rev: entity.maxRev,
                ...(meta.line ? { line: meta.line } : {})
              }
            )
          ]
        };
      }

      const isRetracted = record.retracted === true;
      const hasExplicitFalseRetracted =
        Object.prototype.hasOwnProperty.call(record, "retracted") &&
        record.retracted === false;

      if (entity.latestRetracted && !isRetracted && !hasExplicitFalseRetracted) {
        return {
          ok: false,
          status: "rejected",
          errors: [
            makeError(
              "implicit_restoration",
              `Restoring retracted entity (${record.kind}, ${record.id}) at rev ${record.rev} requires explicit retracted: false`,
              {
                kind: record.kind,
                id: record.id,
                rev: record.rev,
                ...(meta.line ? { line: meta.line } : {})
              }
            )
          ]
        };
      }

      // 5. Commit accepted record to stream & entity state.
      stream.bySeq.set(record.seq, canonical);
      stream.maxSeq = record.seq;
      entity.byRev.set(record.rev, { seq: record.seq, canonical, canonicalWithoutSeq });
      entity.maxRev = record.rev;
      entity.latestRetracted = isRetracted;
      entity.latestRecord = record;

      return { ok: true, status: "applied", errors: [] };
    }

    /**
     * Inspect cross-record links across current active snapshots per stream.
     * Forward references and unresolved references are allowed by v1; this
     * returns them explicitly so consumers/fixtures can audit what resolved
     * and what remains unresolved.
     */
    function inspectCrossReferences() {
      const unresolved = [];
      for (const stream of streams.values()) {
        const activeOrders = new Map();
        const activeCharges = new Set();

        for (const entity of stream.entities.values()) {
          if (entity.latestRetracted || !entity.latestRecord) continue;
          if (entity.kind === "order") {
            activeOrders.set(entity.id, entity.latestRecord.data);
          } else if (entity.kind === "charge") {
            activeCharges.add(entity.id);
          }
        }

        for (const entity of stream.entities.values()) {
          if (entity.latestRetracted || !entity.latestRecord) continue;
          if (entity.kind !== "charge" && entity.kind !== "refund") continue;
          const links = entity.latestRecord.data.links;

          if (Array.isArray(links.orders)) {
            for (const link of links.orders) {
              if (!activeOrders.has(link.order_id)) {
                unresolved.push({
                  source: stream.source,
                  store_id: stream.store_id,
                  from_kind: entity.kind,
                  from_id: entity.id,
                  link_type: "order",
                  target_order_id: link.order_id,
                  state: link.state
                });
              }
            }
          }

          if (Array.isArray(links.lines)) {
            for (const link of links.lines) {
              const order = activeOrders.get(link.order_id);
              const hasLine =
                order &&
                Array.isArray(order.lines) &&
                order.lines.some((l) => l.id === link.line_id);
              if (!hasLine) {
                unresolved.push({
                  source: stream.source,
                  store_id: stream.store_id,
                  from_kind: entity.kind,
                  from_id: entity.id,
                  link_type: "line",
                  target_order_id: link.order_id,
                  target_line_id: link.line_id,
                  state: link.state
                });
              }
            }
          }

          if (Array.isArray(links.delivery_groups)) {
            for (const link of links.delivery_groups) {
              const order = activeOrders.get(link.order_id);
              const hasGroup =
                order &&
                Array.isArray(order.delivery_groups) &&
                order.delivery_groups.some((g) => g.id === link.delivery_group_id);
              if (!hasGroup) {
                unresolved.push({
                  source: stream.source,
                  store_id: stream.store_id,
                  from_kind: entity.kind,
                  from_id: entity.id,
                  link_type: "delivery_group",
                  target_order_id: link.order_id,
                  target_delivery_group_id: link.delivery_group_id,
                  state: link.state
                });
              }
            }
          }

          if (Array.isArray(links.charges)) {
            for (const link of links.charges) {
              if (!activeCharges.has(link.charge_id)) {
                unresolved.push({
                  source: stream.source,
                  store_id: stream.store_id,
                  from_kind: entity.kind,
                  from_id: entity.id,
                  link_type: "charge",
                  target_charge_id: link.charge_id,
                  state: link.state
                });
              }
            }
          }
        }
      }
      return unresolved;
    }

    function snapshotSummary() {
      const result = [];
      for (const stream of streams.values()) {
        const activeEntities = [];
        const retractedEntities = [];
        for (const entity of stream.entities.values()) {
          const entry = { kind: entity.kind, id: entity.id, rev: entity.maxRev };
          if (entity.latestRetracted) retractedEntities.push(entry);
          else activeEntities.push(entry);
        }
        result.push({
          source: stream.source,
          store_id: stream.store_id,
          max_seq: stream.maxSeq,
          active_entities: activeEntities,
          retracted_entities: retractedEntities
        });
      }
      return result;
    }

    return {
      ingest,
      inspectCrossReferences,
      snapshotSummary
    };
  }

  /**
   * Validate a full JSON Lines byte/string stream and optional stream-info object.
   */
  function validateStream(jsonlInput, options = {}) {
    const errors = [];
    let validatedInfo = null;

    if (options.streamInfo !== undefined) {
      let infoObj = options.streamInfo;
      if (typeof infoObj === "string" || infoObj instanceof Uint8Array || Buffer.isBuffer(infoObj)) {
        const decoded = decodeUtf8Strict(infoObj);
        if (!decoded.ok) {
          return { ok: false, errors: [decoded.error], applied: 0, noops: 0, unresolvedReferences: [] };
        }
        const parsed = parseJsonStrict(decoded.text);
        if (!parsed.ok) {
          return { ok: false, errors: [parsed.error], applied: 0, noops: 0, unresolvedReferences: [] };
        }
        infoObj = parsed.value;
      }
      const infoRes = validateStreamInfo(infoObj, {
        expectSource: options.expectSource,
        expectStoreId: options.expectStoreId,
        afterSeq: options.afterSeq,
        minAvailableSeq: options.minAvailableSeq
      });
      if (!infoRes.ok) {
        return { ok: false, errors: infoRes.errors, applied: 0, noops: 0, unresolvedReferences: [] };
      }
      validatedInfo = infoObj;
    } else if (options.afterSeq !== undefined) {
      if (!Number.isSafeInteger(options.afterSeq) || options.afterSeq < 0) {
        return {
          ok: false,
          errors: [
            makeError(
              "invalid_cursor",
              `Cursor after_seq must be a non-negative safe integer; got ${JSON.stringify(options.afterSeq)}`,
              { after_seq: options.afterSeq }
            )
          ],
          applied: 0,
          noops: 0,
          unresolvedReferences: []
        };
      }
    }

    const parsedStream = parseJsonLinesStrict(jsonlInput);
    if (!parsedStream.ok) {
      return {
        ok: false,
        errors: parsedStream.errors,
        applied: 0,
        noops: 0,
        unresolvedReferences: []
      };
    }

    const session = createStreamSession({
      expectSource: options.expectSource,
      expectStoreId: options.expectStoreId,
      streamInfo: validatedInfo ?? undefined,
      afterSeq: options.afterSeq,
      currencies: options.currencies
    });

    let applied = 0;
    let noops = 0;

    for (const item of parsedStream.records) {
      const res = session.ingest(item.record, { line: item.line });
      if (!res.ok) {
        errors.push(...res.errors);
        return {
          ok: false,
          errors,
          applied,
          noops,
          unresolvedReferences: session.inspectCrossReferences(),
          streams: session.snapshotSummary()
        };
      }
      if (res.status === "applied") applied += 1;
      else if (res.status === "noop") noops += 1;
    }

    return {
      ok: true,
      errors: [],
      applied,
      noops,
      unresolvedReferences: session.inspectCrossReferences(),
      streams: session.snapshotSummary()
    };
  }

  return {
    ordersSchema,
    streamInfoSchema,
    validateRecordSchema,
    validateStreamInfoSchema,
    validateRecord,
    validateStreamInfo,
    createStreamSession,
    validateStream
  };
}
