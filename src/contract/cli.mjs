#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createContractValidator } from "./validator.mjs";

function parseArgs(argv) {
  const opts = {};
  const requireValue = (flag, idx) => {
    const val = argv[idx];
    if (val === undefined) {
      throw new Error(`Missing value for ${flag}`);
    }
    return val;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--stream") {
      opts.streamPath = requireValue(arg, ++i);
    } else if (arg === "--stream-info") {
      opts.streamInfoPath = requireValue(arg, ++i);
    } else if (arg === "--expect-source") {
      opts.expectSource = requireValue(arg, ++i);
    } else if (arg === "--expect-store-id") {
      opts.expectStoreId = requireValue(arg, ++i);
    } else if (arg === "--after-seq") {
      const raw = requireValue(arg, ++i);
      if (!/^(?:0|[1-9][0-9]*)$/.test(raw)) {
        throw new Error(`--after-seq must be a non-negative integer; got ${JSON.stringify(raw)}`);
      }
      const parsed = Number(raw);
      if (!Number.isSafeInteger(parsed)) {
        throw new Error(`--after-seq must be a safe integer; got ${JSON.stringify(raw)}`);
      }
      opts.afterSeq = parsed;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function usage() {
  return [
    "Usage: node src/contract/cli.mjs [options]",
    "",
    "Compiles Draft 2020-12 v1 schemas with format assertions enabled and",
    "validates an optional JSON Lines stream and stream-info document offline.",
    "",
    "Options:",
    "  --stream <path>           Path to a UTF-8 JSON Lines stream file",
    "  --stream-info <path>      Path to a stream-info JSON file",
    "  --expect-source <source>  Verify expected source namespace",
    "  --expect-store-id <id>    Verify expected store_id",
    "  --after-seq <n>           Verify cursor against stream-info high_water",
    "  -h, --help                Show this help"
  ].join("\n");
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(`${usage()}\n`);
    process.exit(0);
  }

  let validator;
  try {
    validator = createContractValidator();
  } catch (err) {
    process.stderr.write(`error: failed to compile v1 schemas: ${err.message}\n`);
    process.exit(1);
  }

  let streamInfoBytes;
  if (opts.streamInfoPath) {
    try {
      streamInfoBytes = readFileSync(resolve(opts.streamInfoPath));
    } catch (err) {
      process.stderr.write(`error: cannot read stream-info file: ${err.message}\n`);
      process.exit(1);
    }
  }

  if (!opts.streamPath) {
    if (streamInfoBytes !== undefined) {
      const res = validator.validateStream("", {
        streamInfo: streamInfoBytes,
        expectSource: opts.expectSource,
        expectStoreId: opts.expectStoreId,
        afterSeq: opts.afterSeq
      });
      if (!res.ok) {
        for (const e of res.errors) {
          process.stderr.write(`error [${e.code}]: ${e.message}\n`);
        }
        process.exit(1);
      }
    }
    process.stdout.write(
      JSON.stringify({
        ok: true,
        schemas_compiled: ["orders-v1.schema.json", "stream-info-v1.schema.json"],
        stream_info_validated: streamInfoBytes !== undefined
      }) + "\n"
    );
    process.exit(0);
  }

  let streamBytes;
  try {
    streamBytes = readFileSync(resolve(opts.streamPath));
  } catch (err) {
    process.stderr.write(`error: cannot read stream file: ${err.message}\n`);
    process.exit(1);
  }

  const result = validator.validateStream(streamBytes, {
    streamInfo: streamInfoBytes,
    expectSource: opts.expectSource,
    expectStoreId: opts.expectStoreId,
    afterSeq: opts.afterSeq
  });

  if (!result.ok) {
    for (const e of result.errors) {
      process.stderr.write(`error [${e.code}]: ${e.message}\n`);
    }
    process.exit(1);
  }

  process.stdout.write(
    JSON.stringify({
      ok: true,
      schemas_compiled: ["orders-v1.schema.json", "stream-info-v1.schema.json"],
      records_applied: result.applied,
      records_noop: result.noops,
      unresolved_references: result.unresolvedReferences.length
    }) + "\n"
  );
}

main();
