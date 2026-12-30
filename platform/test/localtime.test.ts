// Charts in browser-local time (web/src/shared/localTime.ts, shared with ARTREKHA).
process.env.TZ = "America/New_York"; // Node re-reads TZ; fixes the "browser" zone for this file
import { test } from "node:test";
import assert from "node:assert/strict";
import { localizeFigure, localPlotlyTime } from "../../web/src/shared/localTime.ts";

const T = Date.UTC(2026, 10, 30, 6, 5, 0); // 06:05 UTC = 01:05 in New York (EST)

test("local wall-clock strings, no zone", () => {
  assert.equal(localPlotlyTime(T), "2026-11-30 01:05:00.000");
  assert.equal(localPlotlyTime("2026-11-30T06:05:00Z"), "2026-11-30 01:05:00.000");
});

test("date axes: epoch numbers and zoned ISO strings become local; other axes and values are untouched", () => {
  const { data, layout } = localizeFigure(
    [{ type: "scatter", x: [T, "2026-11-30T06:05:00Z"], y: [1, 2] }, { type: "bar", x: ["a", "b"], y: [T, 3] }],
    { xaxis: { type: "date", range: [T, T + 3_600_000] } },
  );
  assert.deepEqual((data[0] as { x: unknown[] }).x, ["2026-11-30 01:05:00.000", "2026-11-30 01:05:00.000"]);
  assert.deepEqual((data[0] as { y: unknown[] }).y, [1, 2], "numbers on a value axis stay numbers");
  assert.deepEqual((data[1] as { y: unknown[] }).y, [T, 3], "y is not a date axis");
  assert.deepEqual((layout as { xaxis: { range: unknown[] } }).xaxis.range, ["2026-11-30 01:05:00.000", "2026-11-30 02:05:00.000"]);
});

test("swimlane bars: the start (base) is localised, the duration stays in ms", () => {
  const { data } = localizeFigure([{ type: "bar", orientation: "h", base: [T], x: [600_000], y: ["10.0.0.1"] }], { xaxis: { type: "date" } });
  assert.deepEqual((data[0] as { base: unknown[] }).base, ["2026-11-30 01:05:00.000"]);
  assert.deepEqual((data[0] as { x: unknown[] }).x, [600_000]);
});

test("shapes and annotations on a date axis move too; paper-referenced ones do not", () => {
  const { layout } = localizeFigure([], { xaxis: { type: "date" }, shapes: [{ xref: "x", x0: T, x1: T }, { xref: "paper", x0: 0, x1: 1 }], annotations: [{ xref: "x", x: T }] });
  const l = layout as { shapes: { x0: unknown }[]; annotations: { x: unknown }[] };
  assert.equal(l.shapes[0].x0, "2026-11-30 01:05:00.000");
  assert.equal(l.shapes[1].x0, 0);
  assert.equal(l.annotations[0].x, "2026-11-30 01:05:00.000");
});
