import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createContractValidator,
  parseJsonStrict,
  parseJsonLinesStrict,
  canonicalJson
} from "../src/contract/validator.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, "..");

const validator = createContractValidator();

function makeOrder(overrides = {}) {
  const base = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    seq: 1,
    kind: "order",
    id: "o1",
    rev: 1,
    source_id: "DEMO-1",
    observed_at: "2026-01-01T12:00:00Z",
    data: {
      placed: "2026-01-01",
      status: "placed",
      currency: "USD",
      lines: [
        {
          id: "l1",
          title: "Sample notebook",
          quantity: 2,
          unit_price: { amount: "6.00", currency: "USD" },
          product_ids: [{ namespace: "amazon.asin", value: "B000DEMO01" }]
        }
      ],
      delivery_groups: null,
      adjustments: [],
      planned_tenders: null,
      totals: [
        {
          label: "Grand Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "order",
          basis: "unknown"
        }
      ],
      coverage: {
        lines: {
          view: "details",
          scope: "o1",
          state: "complete",
          observed_at: "2026-01-01T12:00:00Z"
        },
        payments: { state: "unknown" },
        planned_tenders: { state: "unknown" }
      },
      merchant: { name: "Example Retailer" }
    }
  };
  return {
    ...base,
    ...overrides,
    data:
      overrides.data === null
        ? null
        : overrides.data
          ? { ...base.data, ...overrides.data }
          : base.data
  };
}

function makeCharge(overrides = {}) {
  const base = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    seq: 2,
    kind: "charge",
    id: "c1",
    rev: 1,
    source_id: null,
    observed_at: "2026-01-03T12:00:00Z",
    data: {
      status: "completed",
      date: "2026-01-02",
      amount: { amount: "-12.00", currency: "USD" },
      tender: { type: "card", network: "Visa", last4: "1234" },
      view: "related_transactions",
      links: {
        orders: [
          { order_id: "o1", state: "confirmed", basis: "related_transactions" }
        ],
        lines: null,
        delivery_groups: null
      }
    }
  };
  return {
    ...base,
    ...overrides,
    data:
      overrides.data === null
        ? null
        : overrides.data
          ? { ...base.data, ...overrides.data }
          : base.data
  };
}

function makeRefund(overrides = {}) {
  const base = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    seq: 3,
    kind: "refund",
    id: "r1",
    rev: 1,
    source_id: null,
    observed_at: "2026-02-01T12:00:00Z",
    data: {
      status: "completed",
      date: "2026-01-30",
      amount: { amount: "6.00", currency: "USD" },
      tender: { type: "card" },
      view: "related_transactions",
      links: {
        orders: [
          { order_id: "o1", state: "confirmed", basis: "related_transactions" }
        ],
        lines: null,
        delivery_groups: null,
        charges: null
      }
    }
  };
  return {
    ...base,
    ...overrides,
    data:
      overrides.data === null
        ? null
        : overrides.data
          ? { ...base.data, ...overrides.data }
          : base.data
  };
}

function toJsonl(records) {
  return records.map((r) => JSON.stringify(r)).join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// 1. Schema compilation and reference artifacts
// ---------------------------------------------------------------------------

test("Draft 2020-12 schemas compile in strict mode with format assertions", () => {
  const compiled = createContractValidator();
  assert.equal(compiled.ordersSchema.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.equal(compiled.streamInfoSchema.$schema, "https://json-schema.org/draft/2020-12/schema");

  // Confirm date and date-time format assertions are actively enforced.
  const badDateOrder = makeOrder({ data: { placed: "2026-02-30" } });
  assert.equal(compiled.validateRecordSchema(badDateOrder).ok, false);

  const badDateTimeOrder = makeOrder({ observed_at: "2026-02-30T12:00:00Z" });
  assert.equal(compiled.validateRecordSchema(badDateTimeOrder).ok, false);
});

test("reference stream and matching stream-info pass full offline validation", () => {
  const streamBytes = readFileSync(join(REPO_ROOT, "examples", "reference-stream.jsonl"));
  const infoBytes = readFileSync(join(REPO_ROOT, "examples", "reference-stream-info.json"));

  const res = validator.validateStream(streamBytes, {
    streamInfo: infoBytes,
    expectSource: "amazon",
    expectStoreId: "demo",
    afterSeq: 0
  });
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.applied, 3);
  assert.equal(res.noops, 0);
  assert.deepEqual(res.unresolvedReferences, []);
});

test("offline CLI validates reference stream and rejects mismatches", () => {
  const cliPath = join(REPO_ROOT, "src", "contract", "cli.mjs");
  const streamPath = join(REPO_ROOT, "examples", "reference-stream.jsonl");
  const infoPath = join(REPO_ROOT, "examples", "reference-stream-info.json");

  const stdout = execFileSync(
    process.execPath,
    [
      cliPath,
      "--stream",
      streamPath,
      "--stream-info",
      infoPath,
      "--expect-source",
      "amazon",
      "--expect-store-id",
      "demo",
      "--after-seq",
      "0"
    ],
    { encoding: "utf8" }
  );
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.records_applied, 3);

  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        [
          cliPath,
          "--stream",
          streamPath,
          "--stream-info",
          infoPath,
          "--expect-store-id",
          "wrong-store"
        ],
        { stdio: "pipe" }
      ),
    (err) => err.status === 1 && String(err.stderr).includes("store_id_mismatch")
  );
});

// ---------------------------------------------------------------------------
// 2. Positive contract tests
// ---------------------------------------------------------------------------

test("accepts rich order with delivery groups, signed adjustments, mixed planned tenders, and group total", () => {
  const order = makeOrder({
    data: {
      placed: "2026-01-10",
      status: "partially_shipped",
      currency: "USD",
      lines: [
        {
          id: "l1",
          title: "Notebook",
          quantity: 3,
          cancelled_quantity: 1,
          unit_price: { amount: "10.00", currency: "USD" },
          extended_price: { amount: "20.00", currency: "USD" },
          product_ids: [
            { namespace: "amazon.asin", value: "B000DEMO01" },
            { namespace: "gtin", value: "0012345678905" },
            { namespace: "merchant.sku", value: "00042" }
          ]
        },
        {
          id: "l2",
          title: null,
          quantity: null,
          cancelled_quantity: null,
          unit_price: null,
          extended_price: { amount: "30.00", currency: "USD" },
          product_ids: null
        }
      ],
      delivery_groups: [
        {
          id: "g1",
          status: "delivered",
          lines: [
            { line_id: "l1", quantity: 2 },
            { line_id: "l2", quantity: null }
          ]
        }
      ],
      adjustments: [
        {
          type: "subscribe_and_save",
          amount: { amount: "-2.00", currency: "USD" },
          line_id: "l1"
        },
        {
          type: "tax",
          amount: { amount: "2.00", currency: "USD" },
          delivery_group_id: "g1"
        },
        {
          type: "shipping",
          amount: { amount: "0.00", currency: "USD" }
        }
      ],
      planned_tenders: [
        { id: "pt_gift", type: "gift_card", amount: { amount: "20.00", currency: "USD" } },
        { id: "pt_rewards", type: "rewards", amount: { amount: "5.00", currency: "USD" } },
        {
          id: "pt_card",
          type: "card",
          network: "Visa",
          last4: "4242",
          amount: { amount: "25.00", currency: "USD" }
        }
      ],
      totals: [
        {
          label: "Order Total",
          value: { amount: "50.00", currency: "USD" },
          scope: "order",
          basis: "before_tenders"
        },
        {
          label: "Remaining Due",
          value: { amount: "25.00", currency: "USD" },
          scope: "order",
          basis: "remaining_due",
          applied_tender_ids: ["pt_gift", "pt_rewards"]
        },
        {
          label: "Shipment 1 Total",
          value: { amount: "50.00", currency: "USD" },
          scope: "delivery_group",
          delivery_group_id: "g1",
          basis: "before_tenders"
        },
        {
          label: "Refund Total",
          value: { amount: "10.00", currency: "USD" },
          scope: "order",
          basis: "refund_total"
        }
      ],
      coverage: {
        lines: { state: "complete", scope: "o1", view: "invoice", observed_at: "2026-01-10T15:00:00Z" },
        payments: { state: "partial", scope: "o1", view: "invoice", observed_at: "2026-01-10T15:00:00Z" },
        planned_tenders: { state: "complete", scope: "o1", view: "invoice", observed_at: "2026-01-10T15:00:00Z" },
        delivery_groups: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-10T15:00:00Z" },
        adjustments: { state: "complete", scope: "o1", view: "invoice", observed_at: "2026-01-10T15:00:00Z" },
        totals: { state: "complete", scope: "o1", view: "invoice", observed_at: "2026-01-10T15:00:00Z" }
      }
    },
    extensions: {
      amazon: { subscribe_and_save: true },
      "custom.v1_meta": { note: "synthetic" }
    }
  });
  const res = validator.validateRecord(order);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
});

test("accepts sparse receipt order, zero-dollar order, unknown funding coverage, and confirmed empty collections", () => {
  const sparseReceipt = makeOrder({
    source: "receipts",
    source_id: null,
    data: {
      placed: null,
      status: "captured",
      currency: "EUR",
      merchant: { name: "Corner Bookshop" },
      lines: null,
      delivery_groups: null,
      adjustments: null,
      planned_tenders: null,
      totals: [
        {
          label: "Total",
          value: { amount: "25.00", currency: "EUR" },
          scope: "order",
          basis: "remaining_due",
          applied_tender_ids: null
        }
      ],
      coverage: {
        lines: { state: "unknown" },
        payments: { state: "unknown" },
        planned_tenders: { state: "unknown" }
      }
    }
  });
  assert.equal(validator.validateRecord(sparseReceipt).ok, true);

  const zeroOrder = makeOrder({
    data: {
      lines: [
        {
          id: "l1",
          title: "Free digital booklet",
          quantity: 1,
          unit_price: { amount: "0", currency: "USD" },
          extended_price: { amount: "0.00", currency: "USD" }
        }
      ],
      totals: [
        {
          label: "Grand Total",
          value: { amount: "0.00", currency: "USD" },
          scope: "order",
          basis: "before_tenders"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(zeroOrder).ok, true);

  const confirmedEmpty = makeOrder({
    data: {
      lines: [],
      delivery_groups: [],
      adjustments: [],
      planned_tenders: [],
      totals: [],
      coverage: {
        lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        payments: { state: "unknown" },
        planned_tenders: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        delivery_groups: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        adjustments: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        totals: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" }
      }
    }
  });
  assert.equal(validator.validateRecord(confirmedEmpty).ok, true);
});

test("accepts shared charge, candidate links, refund with parent charges, tombstones, and additive v1 fields", () => {
  const sharedCharge = makeCharge({
    future_envelope_field: "ignored-by-v1-consumers",
    data: {
      status: "pending",
      date: null,
      amount: { amount: "-30.00", currency: "USD" },
      tender: null,
      view: "related_transactions",
      future_data_field: 42,
      links: {
        orders: [
          {
            order_id: "oA",
            state: "confirmed",
            basis: "invoice",
            amount: { amount: "12.00", currency: "USD" }
          },
          {
            order_id: "oB",
            state: "candidate",
            basis: "amount_hint",
            amount: null
          }
        ],
        lines: [
          {
            order_id: "oA",
            line_id: "l1",
            state: "confirmed",
            basis: "invoice",
            quantity: 1,
            amount: { amount: "12.00", currency: "USD" }
          }
        ],
        delivery_groups: [
          {
            order_id: "oA",
            delivery_group_id: "g1",
            state: "candidate",
            basis: "shipment_timing",
            amount: null
          }
        ]
      }
    }
  });
  assert.equal(validator.validateRecord(sharedCharge).ok, true);

  const refundWithParents = makeRefund({
    data: {
      status: "unknown",
      date: null,
      amount: { amount: "0.01", currency: "USD" },
      tender: null,
      view: "returns",
      links: {
        orders: [],
        lines: [],
        delivery_groups: [],
        charges: [
          {
            charge_id: "c1",
            state: "confirmed",
            basis: "related_transactions",
            amount: { amount: "0.01", currency: "USD" }
          },
          {
            charge_id: "c2",
            state: "candidate",
            basis: "same_day_match",
            amount: null
          }
        ]
      }
    }
  });
  assert.equal(validator.validateRecord(refundWithParents).ok, true);

  for (const kind of ["order", "charge", "refund"]) {
    const tombstone = {
      v: 1,
      source: "amazon",
      store_id: "demo",
      seq: 10,
      kind,
      id: `${kind}-1`,
      rev: 2,
      source_id: null,
      observed_at: "2026-01-05T00:00:00Z",
      retracted: true,
      data: null
    };
    assert.equal(validator.validateRecord(tombstone).ok, true);
  }

  const streamInfo = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    high_water: 0,
    future_info_field: true
  };
  assert.equal(validator.validateStreamInfo(streamInfo).ok, true);
});

// ---------------------------------------------------------------------------
// 3. Negative schema tests (versions, amounts, formats, totals, links, envelope)
// ---------------------------------------------------------------------------

test("rejects incompatible versions on records and stream-info", () => {
  for (const badV of [0, 2, "1", null, true]) {
    const rec = makeOrder({ v: badV });
    const res = validator.validateRecord(rec);
    assert.equal(res.ok, false, `expected version ${JSON.stringify(badV)} to fail`);
    assert.ok(res.errors.some((e) => e.code === "unsupported_version"));

    const infoRes = validator.validateStreamInfo({
      v: badV,
      source: "amazon",
      store_id: "demo",
      high_water: 0
    });
    assert.equal(infoRes.ok, false);
  }
  const missingV = makeOrder();
  delete missingV.v;
  assert.equal(validator.validateRecord(missingV).ok, false);
});

test("rejects invalid amounts across magnitude, adjustment, debit, and credit", () => {
  const invalidMagnitudes = [
    "-1.00",
    "-0",
    "-0.00",
    "+12.00",
    "01.00",
    "12.",
    ".50",
    "1e2",
    "1E2",
    "12.00 ",
    "",
    12.0
  ];
  for (const amt of invalidMagnitudes) {
    const rec = makeOrder({
      data: {
        totals: [
          {
            label: "Total",
            value: { amount: amt, currency: "USD" },
            scope: "order",
            basis: "unknown"
          }
        ]
      }
    });
    assert.equal(
      validator.validateRecord(rec).ok,
      false,
      `expected invalid magnitude ${JSON.stringify(amt)} to be rejected`
    );
  }

  const invalidAdjustments = ["-0", "-0.00", "+2.00", "-01.00", "1e2", 2.0, ""];
  for (const amt of invalidAdjustments) {
    const rec = makeOrder({
      data: {
        adjustments: [{ type: "discount", amount: { amount: amt, currency: "USD" } }]
      }
    });
    assert.equal(
      validator.validateRecord(rec).ok,
      false,
      `expected invalid adjustment ${JSON.stringify(amt)} to be rejected`
    );
  }

  const invalidDebits = ["0", "0.00", "-0", "-0.00", "12.00", "+12.00", "-01.00", "-1e2", -12.0];
  for (const amt of invalidDebits) {
    const rec = makeCharge({
      data: { amount: { amount: amt, currency: "USD" } }
    });
    assert.equal(
      validator.validateRecord(rec).ok,
      false,
      `expected invalid debit ${JSON.stringify(amt)} to be rejected`
    );
  }

  const invalidCredits = ["0", "0.00", "-0", "-0.00", "-6.00", "+6.00", "01.00", "6e0", 6.0];
  for (const amt of invalidCredits) {
    const rec = makeRefund({
      data: { amount: { amount: amt, currency: "USD" } }
    });
    assert.equal(
      validator.validateRecord(rec).ok,
      false,
      `expected invalid credit ${JSON.stringify(amt)} to be rejected`
    );
  }
});

test("rejects invalid currencies (syntax and ISO 4217 membership)", () => {
  for (const badSyntax of ["usd", "US", "USDD", "123", ""]) {
    const rec = makeOrder({ data: { currency: badSyntax } });
    assert.equal(validator.validateRecordSchema(rec).ok, false);
  }

  // Syntactically valid 3 uppercase letters, but not an active ISO 4217 code.
  const unknownCurrencyOrder = makeOrder({
    data: {
      currency: "ZZZ",
      lines: [
        {
          id: "l1",
          title: "Item",
          quantity: 1,
          unit_price: { amount: "5.00", currency: "ZZZ" }
        }
      ],
      totals: [
        { label: "Total", value: { amount: "5.00", currency: "ZZZ" }, scope: "order", basis: "unknown" }
      ]
    }
  });
  assert.equal(validator.validateRecordSchema(unknownCurrencyOrder).ok, true);
  const semRes = validator.validateRecord(unknownCurrencyOrder);
  assert.equal(semRes.ok, false);
  assert.ok(semRes.errors.every((e) => e.code === "unknown_currency"));

  const unknownCurrencyCharge = makeCharge({
    data: { amount: { amount: "-5.00", currency: "AAA" } }
  });
  const chargeRes = validator.validateRecord(unknownCurrencyCharge);
  assert.equal(chargeRes.ok, false);
  assert.equal(chargeRes.errors[0].code, "unknown_currency");
});

test("rejects invalid namespaces, identifiers, dates, timestamps, and counters", () => {
  const cases = [
    ["uppercase source", makeOrder({ source: "Amazon" })],
    ["digit-leading source", makeOrder({ source: "1amazon" })],
    ["double-dot source", makeOrder({ source: "amazon..us" })],
    ["empty store_id", makeOrder({ store_id: "" })],
    ["seq 0", makeOrder({ seq: 0 })],
    ["seq float", makeOrder({ seq: 1.5 })],
    ["seq above MAX_SAFE_INTEGER", makeOrder({ seq: 9007199254740992 })],
    ["rev 0", makeOrder({ rev: 0 })],
    ["empty id", makeOrder({ id: "" })],
    ["empty source_id", makeOrder({ source_id: "" })],
    ["invalid kind", makeOrder({ kind: "shipment" })],
    ["non-UTC +00:00", makeOrder({ observed_at: "2026-01-01T12:00:00+00:00" })],
    ["non-UTC offset", makeOrder({ observed_at: "2026-01-01T12:00:00-08:00" })],
    ["lowercase z", makeOrder({ observed_at: "2026-01-01T12:00:00z" })],
    ["invalid leap day date", makeOrder({ data: { placed: "2026-02-29" } })],
    ["timestamp in date field", makeOrder({ data: { placed: "2026-01-01T12:00:00Z" } })],
    ["invalid product_id namespace", makeOrder({
      data: {
        lines: [{ id: "l1", title: "X", quantity: 1, product_ids: [{ namespace: "Amazon.ASIN", value: "B1" }] }]
      }
    })],
    ["invalid extensions key", makeOrder({ extensions: { "BadKey": {} } })],
    ["non-object extensions value", makeOrder({ extensions: { amazon: "not-an-object" } })],
    ["bad last4", makeCharge({ data: { tender: { type: "card", last4: "123" } } })],
    ["invalid charge status", makeCharge({ data: { status: "posted" } })],
    ["invalid refund status", makeRefund({ data: { status: "issued" } })]
  ];

  for (const [label, rec] of cases) {
    assert.equal(validator.validateRecord(rec).ok, false, `expected "${label}" to be rejected`);
  }
});

test("requires delivery_group_id only for delivery_group-scoped totals", () => {
  const orderScopeWithGroupId = makeOrder({
    data: {
      totals: [
        {
          label: "Grand Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "order",
          delivery_group_id: "g1",
          basis: "unknown"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(orderScopeWithGroupId).ok, false);

  const orderScopeWithNullGroupId = makeOrder({
    data: {
      totals: [
        {
          label: "Grand Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "order",
          delivery_group_id: null,
          basis: "unknown"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(orderScopeWithNullGroupId).ok, false);

  const groupScopeMissingGroupId = makeOrder({
    data: {
      delivery_groups: [{ id: "g1", status: "shipped", lines: [] }],
      totals: [
        {
          label: "Group Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "delivery_group",
          basis: "unknown"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(groupScopeMissingGroupId).ok, false);

  const groupScopeEmptyGroupId = makeOrder({
    data: {
      delivery_groups: [{ id: "g1", status: "shipped", lines: [] }],
      totals: [
        {
          label: "Group Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "delivery_group",
          delivery_group_id: "",
          basis: "unknown"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(groupScopeEmptyGroupId).ok, false);
});

test("enforces coverage coupling and malformed link/tombstone rejections", () => {
  const invalidCases = [
    // Coverage coupling
    [
      "null lines with complete coverage",
      makeOrder({
        data: {
          lines: null,
          coverage: {
            lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
            payments: { state: "unknown" },
            planned_tenders: { state: "unknown" }
          }
        }
      })
    ],
    [
      "empty lines with unknown coverage",
      makeOrder({
        data: {
          lines: [],
          coverage: {
            lines: { state: "unknown" },
            payments: { state: "unknown" },
            planned_tenders: { state: "unknown" }
          }
        }
      })
    ],
    [
      "null planned_tenders with partial coverage",
      makeOrder({
        data: {
          planned_tenders: null,
          coverage: {
            lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
            payments: { state: "unknown" },
            planned_tenders: { state: "partial", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" }
          }
        }
      })
    ],
    [
      "empty planned_tenders with unknown coverage",
      makeOrder({
        data: {
          planned_tenders: [],
          coverage: {
            lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
            payments: { state: "unknown" },
            planned_tenders: { state: "unknown" }
          }
        }
      })
    ],
    [
      "complete coverage missing provenance",
      makeOrder({
        data: {
          coverage: {
            lines: { state: "complete" },
            payments: { state: "unknown" },
            planned_tenders: { state: "unknown" }
          }
        }
      })
    ],
    // Malformed links
    [
      "charge with links.charges array",
      makeCharge({
        data: {
          links: {
            orders: null,
            lines: null,
            delivery_groups: null,
            charges: []
          }
        }
      })
    ],
    [
      "charge with links.charges null",
      makeCharge({
        data: {
          links: {
            orders: null,
            lines: null,
            delivery_groups: null,
            charges: null
          }
        }
      })
    ],
    [
      "refund missing links.charges",
      makeRefund({
        data: {
          links: {
            orders: null,
            lines: null,
            delivery_groups: null
          }
        }
      })
    ],
    [
      "line link missing order_id",
      makeCharge({
        data: {
          links: {
            orders: null,
            lines: [{ line_id: "l1", state: "confirmed", basis: "invoice" }],
            delivery_groups: null
          }
        }
      })
    ],
    [
      "delivery_group link missing order_id",
      makeCharge({
        data: {
          links: {
            orders: null,
            lines: null,
            delivery_groups: [{ delivery_group_id: "g1", state: "confirmed", basis: "invoice" }]
          }
        }
      })
    ],
    [
      "invalid link state",
      makeCharge({
        data: {
          links: {
            orders: [{ order_id: "o1", state: "inferred", basis: "guess" }],
            lines: null,
            delivery_groups: null
          }
        }
      })
    ],
    [
      "negative link amount",
      makeCharge({
        data: {
          links: {
            orders: [
              {
                order_id: "o1",
                state: "confirmed",
                basis: "invoice",
                amount: { amount: "-5.00", currency: "USD" }
              }
            ],
            lines: null,
            delivery_groups: null
          }
        }
      })
    ],
    [
      "line link quantity 0",
      makeCharge({
        data: {
          links: {
            orders: null,
            lines: [
              {
                order_id: "o1",
                line_id: "l1",
                state: "confirmed",
                basis: "invoice",
                quantity: 0
              }
            ],
            delivery_groups: null
          }
        }
      })
    ],
    // Tombstone envelope violations
    ["retracted true with non-null data", makeOrder({ retracted: true })],
    ["retracted false with null data", makeOrder({ retracted: false, data: null })],
    ["omitted retracted with null data", makeOrder({ data: null })]
  ];

  for (const [label, rec] of invalidCases) {
    assert.equal(validator.validateRecord(rec).ok, false, `expected "${label}" to be rejected`);
  }
});

// ---------------------------------------------------------------------------
// 4. Wire framing and strict JSON parsing
// ---------------------------------------------------------------------------

test("rejects wire framing violations: blank lines, CRLF, missing LF, invalid UTF-8, BOM, duplicate keys, non-objects, stream-info on record channel", () => {
  const validLine = JSON.stringify(makeOrder());

  assert.equal(parseJsonLinesStrict(`${validLine}\n\n`).errors[0].code, "blank_line");
  assert.equal(parseJsonLinesStrict(validLine).errors[0].code, "partial_final_record");
  assert.equal(parseJsonLinesStrict(`${validLine}\r\n`).errors[0].code, "crlf_line_ending");
  assert.equal(parseJsonLinesStrict(`${validLine.slice(0, 1)}\r${validLine.slice(1)}\n`).errors[0].code, "crlf_line_ending");
  assert.equal(
    parseJsonLinesStrict(Buffer.from([0xff, 0xfe, 0x0a])).errors[0].code,
    "invalid_utf8"
  );
  assert.equal(
    parseJsonLinesStrict(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`${validLine}\n`)])).errors[0].code,
    "utf8_bom"
  );
  assert.equal(parseJsonLinesStrict("{not-json\n").errors[0].code, "malformed_json");
  assert.equal(parseJsonLinesStrict("[1,2,3]\n").errors[0].code, "non_object_line");

  // Duplicate keys: top-level, nested, and Unicode escape equivalent
  assert.equal(parseJsonStrict('{"a":1,"a":2}').error.code, "duplicate_key");
  assert.equal(parseJsonStrict('{"a":{"x":1,"y":2,"x":3}}').error.code, "duplicate_key");
  assert.equal(parseJsonStrict('{"a":1,"\\u0061":2}').error.code, "duplicate_key");
  // Safe with __proto__ and escaped backslashes
  assert.equal(parseJsonStrict('{"__proto__":1,"path":"a\\\\b"}').ok, true);
  assert.equal(parseJsonStrict('{"__proto__":1,"__proto__":2}').error.code, "duplicate_key");

  // stream-info mixed into JSONL record stream is rejected
  const mixed = `${validLine}\n${JSON.stringify({ v: 1, source: "amazon", store_id: "demo", high_water: 1 })}\n`;
  const mixedRes = validator.validateStream(mixed);
  assert.equal(mixedRes.ok, false);
  assert.equal(mixedRes.errors[0].line, 2);
});

// ---------------------------------------------------------------------------
// 5. Semantic checks beyond JSON Schema (single-record)
// ---------------------------------------------------------------------------

test("rejects duplicate local IDs, cancelled > ordered, broken same-snapshot refs, and optional coverage mismatch", () => {
  const dupLine = makeOrder({
    data: {
      lines: [
        { id: "l1", title: "A", quantity: 1 },
        { id: "l1", title: "B", quantity: 1 }
      ]
    }
  });
  assert.equal(validator.validateRecord(dupLine).errors[0].code, "duplicate_line_id");

  const dupGroup = makeOrder({
    data: {
      delivery_groups: [
        { id: "g1", status: "shipped", lines: [] },
        { id: "g1", status: "pending", lines: [] }
      ]
    }
  });
  assert.equal(validator.validateRecord(dupGroup).errors[0].code, "duplicate_delivery_group_id");

  const dupPlanned = makeOrder({
    data: {
      planned_tenders: [
        { id: "pt1", type: "gift_card", amount: { amount: "5.00", currency: "USD" } },
        { id: "pt1", type: "card", amount: null }
      ],
      coverage: {
        lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        payments: { state: "unknown" },
        planned_tenders: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" }
      }
    }
  });
  assert.equal(validator.validateRecord(dupPlanned).errors[0].code, "duplicate_planned_tender_id");

  const overCancelled = makeOrder({
    data: {
      lines: [{ id: "l1", title: "Item", quantity: 2, cancelled_quantity: 3 }]
    }
  });
  assert.equal(validator.validateRecord(overCancelled).errors[0].code, "cancelled_exceeds_ordered");

  const badGroupLineRef = makeOrder({
    data: {
      delivery_groups: [{ id: "g1", status: "shipped", lines: [{ line_id: "missing", quantity: 1 }] }]
    }
  });
  assert.equal(validator.validateRecord(badGroupLineRef).errors[0].code, "unknown_line_ref");

  const badAdjLineRef = makeOrder({
    data: {
      adjustments: [{ type: "discount", amount: { amount: "-1.00", currency: "USD" }, line_id: "missing" }]
    }
  });
  assert.equal(validator.validateRecord(badAdjLineRef).errors[0].code, "unknown_line_ref");

  const badAdjGroupRef = makeOrder({
    data: {
      adjustments: [{ type: "shipping", amount: { amount: "5.00", currency: "USD" }, delivery_group_id: "g9" }]
    }
  });
  assert.equal(validator.validateRecord(badAdjGroupRef).errors[0].code, "unknown_delivery_group_ref");

  const badTotalGroupRef = makeOrder({
    data: {
      delivery_groups: [{ id: "g1", status: "shipped", lines: [] }],
      totals: [
        {
          label: "Group Total",
          value: { amount: "12.00", currency: "USD" },
          scope: "delivery_group",
          delivery_group_id: "g9",
          basis: "before_tenders"
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(badTotalGroupRef).errors[0].code, "unknown_delivery_group_ref");

  const badAppliedTenderRef = makeOrder({
    data: {
      totals: [
        {
          label: "Remaining Due",
          value: { amount: "10.00", currency: "USD" },
          scope: "order",
          basis: "remaining_due",
          applied_tender_ids: ["pt_missing"]
        }
      ]
    }
  });
  assert.equal(validator.validateRecord(badAppliedTenderRef).errors[0].code, "unknown_planned_tender_ref");

  const badOptionalCoverage = makeOrder({
    data: {
      delivery_groups: null,
      coverage: {
        lines: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" },
        payments: { state: "unknown" },
        planned_tenders: { state: "unknown" },
        delivery_groups: { state: "complete", scope: "o1", view: "details", observed_at: "2026-01-01T12:00:00Z" }
      }
    }
  });
  assert.equal(validator.validateRecord(badOptionalCoverage).errors[0].code, "coverage_mismatch");
});

// ---------------------------------------------------------------------------
// 6. Stream identity, cursors, and all 7+ cross-record replay scenarios
// ---------------------------------------------------------------------------

test("enforces stream identity and cursor validation even on empty streams", () => {
  const emptyInfo = { v: 1, source: "amazon", store_id: "store-new", high_water: 0 };

  const okEmpty = validator.validateStream("", {
    streamInfo: emptyInfo,
    expectSource: "amazon",
    expectStoreId: "store-new",
    afterSeq: 0
  });
  assert.equal(okEmpty.ok, true);
  assert.equal(okEmpty.applied, 0);

  // Replacement store rejects old store_id even at seq 0
  const wrongStore = validator.validateStream("", {
    streamInfo: emptyInfo,
    expectSource: "amazon",
    expectStoreId: "store-old",
    afterSeq: 0
  });
  assert.equal(wrongStore.ok, false);
  assert.equal(wrongStore.errors[0].code, "store_id_mismatch");

  // Future cursor rejected
  const futureCursor = validator.validateStream("", {
    streamInfo: emptyInfo,
    expectSource: "amazon",
    expectStoreId: "store-new",
    afterSeq: 1
  });
  assert.equal(futureCursor.ok, false);
  assert.equal(futureCursor.errors[0].code, "future_cursor");

  // Expired cursor rejected
  const expiredCursor = validator.validateStreamInfo(
    { v: 1, source: "amazon", store_id: "store-new", high_water: 50 },
    { afterSeq: 5, minAvailableSeq: 20 }
  );
  assert.equal(expiredCursor.ok, false);
  assert.equal(expiredCursor.errors[0].code, "expired_cursor");

  // Record exceeding high_water rejected
  const exceedsHighWater = validator.validateStream(toJsonl([makeOrder({ seq: 4 })]), {
    streamInfo: { v: 1, source: "amazon", store_id: "demo", high_water: 3 }
  });
  assert.equal(exceedsHighWater.ok, false);
  assert.equal(exceedsHighWater.errors[0].code, "seq_exceeds_high_water");

  // Invalid stream-info fields rejected
  for (const badInfo of [
    { v: 1, source: "amazon", store_id: "demo", high_water: -1 },
    { v: 1, source: "amazon", store_id: "demo", high_water: 1.5 },
    { v: 1, source: "Amazon", store_id: "demo", high_water: 0 },
    { v: 1, source: "amazon", store_id: "", high_water: 0 },
    { v: 1, source: "amazon", high_water: 0 }
  ]) {
    assert.equal(validator.validateStreamInfo(badInfo).ok, false);
  }

  // Invalid afterSeq rejected even without stream-info
  const badCursor = validator.validateStream("", { afterSeq: -1 });
  assert.equal(badCursor.ok, false);
  assert.equal(badCursor.errors[0].code, "invalid_cursor");

  // Record not strictly after afterSeq rejected
  const notAfterCursor = validator.validateStream(toJsonl([makeOrder({ seq: 2 })]), {
    streamInfo: { v: 1, source: "amazon", store_id: "demo", high_water: 3 },
    afterSeq: 2
  });
  assert.equal(notAfterCursor.ok, false);
  assert.equal(notAfterCursor.errors[0].code, "seq_not_after_cursor");
});

test("sequence scenario 1: exact duplicate replay ignoring key order is a safe no-op", () => {
  const o1 = makeOrder({ seq: 1, rev: 1 });
  // Reconstruct with reversed key order at top level and nested data.
  const o1Reordered = {
    data: Object.fromEntries(Object.entries(o1.data).reverse()),
    observed_at: o1.observed_at,
    source_id: o1.source_id,
    rev: o1.rev,
    id: o1.id,
    kind: o1.kind,
    seq: o1.seq,
    store_id: o1.store_id,
    source: o1.source,
    v: o1.v
  };
  assert.equal(canonicalJson(o1), canonicalJson(o1Reordered));

  const res = validator.validateStream(toJsonl([o1, o1Reordered]));
  assert.equal(res.ok, true);
  assert.equal(res.applied, 1);
  assert.equal(res.noops, 1);
});

test("sequence scenario 2: distinct sources with colliding store, entity, and sequence stay independent", () => {
  const amazonOrder = makeOrder({ source: "amazon", store_id: "shared", seq: 1, id: "o1", rev: 1 });
  const receiptOrder = makeOrder({
    source: "receipts",
    store_id: "shared",
    seq: 1,
    id: "o1",
    rev: 1,
    source_id: null,
    data: {
      merchant: { name: "Other Merchant" },
      lines: [
        {
          id: "l1",
          title: "Local item",
          quantity: 1,
          product_ids: [{ namespace: "gtin", value: "0001234567890" }]
        }
      ]
    }
  });
  const res = validator.validateStream(toJsonl([amazonOrder, receiptOrder]));
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.applied, 2);
  assert.equal(res.streams.length, 2);
});

test("sequence scenario 3: retraction tombstone and explicit restoration with non-contiguous seqs", () => {
  const active = makeOrder({ seq: 1, rev: 1 });
  const tombstone = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    seq: 5,
    kind: "order",
    id: "o1",
    rev: 2,
    source_id: "DEMO-1",
    observed_at: "2026-01-02T12:00:00Z",
    retracted: true,
    data: null
  };
  const restored = makeOrder({
    seq: 12,
    rev: 3,
    observed_at: "2026-01-03T12:00:00Z",
    retracted: false
  });

  const res = validator.validateStream(toJsonl([active, tombstone, restored]));
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.applied, 3);
  assert.equal(res.streams[0].active_entities.length, 1);
  assert.equal(res.streams[0].active_entities[0].rev, 3);
  assert.equal(res.streams[0].retracted_entities.length, 0);
});

test("sequence scenario 4: rejects conflicting content on same seq or reassigned rev", () => {
  const o1 = makeOrder({ seq: 1, rev: 1 });
  const o1ModifiedSameSeq = makeOrder({
    seq: 1,
    rev: 1,
    data: { status: "cancelled" }
  });
  const resSameSeq = validator.validateStream(toJsonl([o1, o1ModifiedSameSeq]));
  assert.equal(resSameSeq.ok, false);
  assert.equal(resSameSeq.errors[0].code, "conflicting_seq");

  // Previous rev assigned to a new seq with identical content
  const o1ReassignedRev = makeOrder({ seq: 2, rev: 1 });
  const resReassigned = validator.validateStream(toJsonl([o1, o1ReassignedRev]));
  assert.equal(resReassigned.ok, false);
  assert.equal(resReassigned.errors[0].code, "duplicate_rev_new_seq");

  // Previous rev assigned to a new seq with conflicting content
  const o1ConflictingRev = makeOrder({ seq: 2, rev: 1, data: { status: "cancelled" } });
  const resConflictingRev = validator.validateStream(toJsonl([o1, o1ConflictingRev]));
  assert.equal(resConflictingRev.ok, false);
  assert.equal(resConflictingRev.errors[0].code, "conflicting_rev");
});

test("sequence scenario 5: rejects stale revisions for an entity", () => {
  const rev2 = makeOrder({ seq: 1, rev: 2 });
  const rev1 = makeOrder({ seq: 2, rev: 1 });
  const res = validator.validateStream(toJsonl([rev2, rev1]));
  assert.equal(res.ok, false);
  assert.equal(res.errors[0].code, "stale_rev");
});

test("sequence scenario 6: rejects implicit restoration without explicit retracted: false", () => {
  const active = makeOrder({ seq: 1, rev: 1 });
  const tombstone = {
    v: 1,
    source: "amazon",
    store_id: "demo",
    seq: 2,
    kind: "order",
    id: "o1",
    rev: 2,
    source_id: "DEMO-1",
    observed_at: "2026-01-02T12:00:00Z",
    retracted: true,
    data: null
  };
  // Omitted `retracted` flag after tombstone must be rejected.
  const implicitRestore = makeOrder({
    seq: 3,
    rev: 3,
    observed_at: "2026-01-03T12:00:00Z"
  });
  assert.equal("retracted" in implicitRestore, false);

  const res = validator.validateStream(toJsonl([active, tombstone, implicitRestore]));
  assert.equal(res.ok, false);
  assert.equal(res.errors[0].code, "implicit_restoration");
});

test("sequence scenario 7: rejects out-of-order delivery of unseen lower sequence", () => {
  const seq2 = makeCharge({ seq: 2, rev: 1 });
  const seq1 = makeOrder({ seq: 1, rev: 1 });
  const res = validator.validateStream(toJsonl([seq2, seq1]));
  assert.equal(res.ok, false);
  assert.equal(res.errors[0].code, "out_of_order_seq");
});

test("allows forward references (refund first) and resolves once target arrives", () => {
  const refundFirst = makeRefund({
    seq: 1,
    rev: 1,
    data: {
      links: {
        orders: [{ order_id: "o1", state: "confirmed", basis: "returns" }],
        lines: null,
        delivery_groups: null,
        charges: [{ charge_id: "c1", state: "confirmed", basis: "returns" }]
      }
    }
  });

  const partialRes = validator.validateStream(toJsonl([refundFirst]));
  assert.equal(partialRes.ok, true);
  assert.equal(partialRes.unresolvedReferences.length, 2);

  const fullRes = validator.validateStream(
    toJsonl([refundFirst, makeOrder({ seq: 2, rev: 1 }), makeCharge({ seq: 3, rev: 1 })])
  );
  assert.equal(fullRes.ok, true);
  assert.deepEqual(fullRes.unresolvedReferences, []);
});
