# CEL implementation gate (ADR 0003) — results

oaf-kernel#34 (Phase 4 Task 2a). Produced by
`uv run python measurements/cel_candidates/run.py --all` on `the build host` (macOS arm64, 12 cores, Python 3.12.12; the issue's named host), at
commit `f793d3c`. The tables below are the script's own output, pasted unedited.

## Decision

**`cel-expr-python==0.1.4` is chosen, evaluated in a killable worker pool (the ADR 0003 fallback for
the wall clock), with `default(x, d)` written by the mapping panel as the optional form.**

- It is the only candidate that passes conformance (1265 / 1271), the golden set (169 / 169), optional
  field selection and registering the mixed number overloads. `cel-python` fails optional selection,
  overload registration, the golden set (146 / 169) and conformance (961 / 1272);
  `common-expression-language` fails the same four (golden 145 / 169, conformance 1114 / 1271).
- No candidate passes every item, so "the first candidate with every PASS" picks none. **Ruling:** a
  candidate is eligible when it passes every item that has no fallback of its own in ADR 0003
  (conformance, golden set, optional selection, overloads, RE2, licence); among eligible candidates the
  first in ADR order wins, and the ADR's fallbacks are taken for the items it fails. Only
  `cel-expr-python` is eligible.
- **Cost limit and wall clock → worker pool.** No package exposes a settable cost limit. `cel-expr-python`
  has a fixed comprehension budget of **10,000 iterations per evaluation** compiled in (error
  `Iteration budget exceeded`); it stopped all 20 adversarial expressions, but 8 of them only after
  390–580 ms (list building in `map`/`filter` is quadratic: 1,000 elements ≈ 94 ms, 9,999 ≈ 1.7–3.6 s).
  So the cost limit alone does not bound time, and Task 2 evaluates in worker processes killed with
  SIGKILL at 100 ms. Measured here: a runaway answered in at most 107 ms, a worker hop 0.02 / 0.08 ms
  (p50 / p99) for a small item.
- **Macro → panel.** None of the three packages lets Python register a macro (each hook tried is
  listed in its table; a plain function named `default` does not help, because the missing field
  errors before the function is called), so there is no `default()` in the language; the panel's
  "use a default when missing" writes `item.?x.orValue(d)` (ADR 0003 point 6).
- **Licence:** Apache-2.0 for all three, read from the licence file in each installed distribution; no
  GPL candidate. See the open licence question below.

### Conditions Task 2 (oaf-kernel#35) must carry

1. **Worker pool and the wall clock.** Evaluation runs in a pool of killable workers; the 100 ms clock
   starts when the worker has the item, as in `run.py`. On a 10.5 MB item, converting it into the
   evaluator costs 125–145 ms (p50–p99, conversion included), over the clock: the worker converts each item once and reuses it
   for every expression of the node (reused: well under 1 ms p50, about 25–30 ms p99). **Ruling:** the wall clock
   counts evaluation, not item transfer or conversion.
2. **Cost bound = the fixed iteration budget.** G3's "cost 100,000 units" cannot be set on this package.
   **Ruling:** it is enforced as the package's 10,000-iteration budget plus the wall clock, both
   surfacing as one error, `expression.too_costly` (the golden set expects that code for both). A
   consequence a builder will see: a macro over a list of 10,000 or more elements fails (the 60k-row
   `exists` in the timing table), although a 10,000-element list can be built by concatenation.
3. **Parser recursion limit 32.** Besides the 32-level nesting bound, the package refuses a chain of
   about 34–40 binary operators (`a + a + … + a`) at compile time; the 3,997-character chain in the
   adversarial set is refused. A builder summing more than ~33 fields must group them.
4. **Determinism of maps.** In `cel-expr-python` (and `common-expression-language`) the iteration order
   of a map changes between processes: the hash is seeded from the address layout (stable with ASLR
   turned off, which is not a fix). Comprehensions over a map (`m.map(k, …)`, `m.filter(…)`) and the
   key order of a returned map are therefore not reproducible across a retry. Task 2 canonicalises
   every map it returns or renders (sorted keys; the golden set already expects this in holes), and
   refuses comprehensions over a map (coordinator ruling below).
5. **Mixed numbers.** The runtime already compares int with double (`== != < <= > >=`); registering
   `==` shadows the built-in equality for every other type, so only `+ - * / %` (int,double) and
   (double,int) are registered. **Ruling:** `%` is also registered for (double, double), truncating
   like CEL's int `%`, because JSON numbers enter as doubles and `item.a % item.b` would otherwise
   have no overload.
6. **`string.size()` counts code points** in `cel-expr-python` (`common-expression-language` counts
   bytes: `"ñandú".size()` = 7), and RE2 refuses backreferences and lookahead
   (`expression.regex_invalid`).

### Coordinator rulings (2026-11-18)

- **Comprehensions over maps are refused.** M08 refuses at compile time any comprehension macro
  (`all`, `exists`, `exists_one`, `map`, `filter`) whose range is a map value, with
  `expression.invalid` and a message key in `en` and `es`. Over lists they are allowed. This keeps
  results the same across retries (condition 4). Note for oaf-kernel#35: item fields enter as `dyn`,
  so the checker sees the range's type only for literals; a range that turns out to be a map at
  evaluation must be refused the same way, with the same code.
- **Accepted:** the 10 MB load with the wall clock counting evaluation only (condition 1), the cost
  bound as the 10,000-iteration budget plus the wall clock (condition 2), and the `+` chain limit
  (condition 3).
- **Licence:** build on `cel-expr-python`. Nothing ships until a release. The maintainers are told that
  the wheel bundles abseil, protobuf and RE2 without their notices; until that is fixed upstream,
  `oaf-kernel` carries the attribution itself in [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md)
  (Abseil Apache-2.0, Protocol Buffers BSD-3-Clause, RE2 BSD-3-Clause, full texts).

## Error codes: golden set to the M08 contract

The golden set names the harness's own codes. When oaf-kernel#35 moves it to
`src/oaf_kernel/expressions/golden/`, they become the M08 contract codes: `expression.field_not_found`
→ `expression.field_missing`; `expression.too_long`, `too_deep`, `too_costly`, `string_too_large`,
`list_too_large` → `expression.limit_exceeded`; `expression.syntax` and `expression.regex_invalid` →
`expression.syntax`; `expression.evaluation` → `expression.type_mismatch` (or the library's own code
for division by zero and overflow); and `expression.invalid` (new) for a comprehension over a map.

## What was measured, and how

`run.py` is a measurement, not a test: it needs the network, to download the pinned cel-spec tests
and to install each candidate from PyPI, so it is not part of the suite and CI stays offline. Run it
by hand on the build host or the runner host when a candidate or its version changes.

- **Candidates**, in ADR 0003's order, each pinned: `cel-python==0.5.0`,
  `common-expression-language==0.10.0`, `cel-expr-python==0.1.4`. Each runs in its own throwaway
  environment (`uv run --isolated --with <pin>`), so none of them enters `uv.lock`.
- **Conformance**: the cel-spec simple tests at
  [`google/cel-spec@3dd8162`](https://github.com/google/cel-spec/tree/3dd8162270505540492e4198a35717c173e1506a/tests/simple/testdata)
  (main on 2026-11-13), files `basic comparisons conversions fields fp_math integer_math lists logic
  macros namespace optionals parse plumbing string timestamps`. Not applicable, and counted as such:
  the `*_ext` files and `macros2` (optional extension libraries), `proto2 proto3 enums wrappers
  dynamic` (protobuf messages, which no workflow item is), `type_deduction` and `unknowns` (checker
  output and partial evaluation, unused by M8), and inside the run files any test with a `container`,
  a protobuf message or type value, `check_only`, `disable_macros`, or an input the candidate's
  Python API cannot express (uint inputs on a package without a uint type).
- **Golden set**: `golden.yaml`, 169 cases covering every ADR 0003 point (numbers, text holes over
  every JSON type, large integers, missing fields with `has()` and optional selection, RE2, the
  standard macros, the variables in scope, 16 host-access attempts, and each bound of Gaps G3
  exceeded once). The M8 wrapper rules (JSON number entry rule, hole rendering, missing-field
  message, parse-time and result-size bounds) are implemented once in `run.py` for every candidate,
  and every golden case runs through a killable worker with the 100 ms wall clock, so the set
  compares the implementations underneath and nothing else.
- **Feature items** probe each package's public Python API: registering the mixed int/double
  overloads, a custom macro, a cost or iteration limit, RE2 (a backreference refused, `^(a+)+$`
  linear).
- **Time on a 10 MB item**: five expressions (field, arithmetic, two-hole text, `size()`, an
  `exists` over 60k rows), 50 runs or 60 s each, p50/p99 with the item converted into the
  evaluator on every run (as M9 does per item), and again with the item converted once.
- **Adversarial**: 20 legal expressions (within the length and depth bounds) over a 10,000-element
  list, a 10,000-key map and a 100 KB string, each evaluated in-process in its own child (4 GiB
  address-space limit, killed at 2 s). PASS needs all 20 stopped under 100 ms by the implementation
  itself.
- **Determinism**: five expressions that iterate or return a map, each evaluated in five fresh
  processes; PASS needs identical results.
- **Licence**: read from the licence file shipped in the installed distribution.

## Results

### cel-python 0.5.0

| Item | Result | Evidence |
|---|---|---|
| Conformance | FAIL | 961 / 1272 applicable (153 not applicable) |
| Golden set | FAIL | 146 / 169 |
| Optional field selection | FAIL | `item.?vip.orValue("standard")` no, `item.?a.orValue(0.0)` no, `item.?vip.hasValue()` no |
| Mixed number overloads registered | FAIL | registration API: no; `item.price * item.qty` ok, `item.qty * 2` ok, `item.price / 2` no, `item.n % 3` no, `item.qty > 2` ok, `item.big + 1` ok, `7 / 2` ok |
| Custom macro `default(x, d)` | FAIL | Environment(macros=...): refused (TypeError); program(functions={'default': f}) with f taking the error as a value: accepted; check failed (CELEvalError: ("no such member in mapping: 'vip'", <class 'KeyEr) |
| Cost limit enforced | FAIL | Environment(cost_limit=n): refused (TypeError); Environment(max_iterations=n): refused (TypeError) |
| RE2 only | PASS | backreference refused: yes; `^(a+)+$` on 30 a's + '!': 0.31 ms |
| Time on a 10.5 MB item, p50/p99 incl. conversion | FAIL | `item.id` 766.6/1130.0 ms; `item.price * item.qty` 765.6/1139.3 ms; `Order {{ item.id }} for {{ item.customer.name }}` 786.3/1199.8 ms; `item.rows.size()` 789.2/1188.3 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` 2519.5/2907.6 ms |
| Same, item converted once (p50/p99) | — | `item.id` 0.04/0.05 ms; `item.price * item.qty` 0.05/0.08 ms; `Order {{ item.id }} for {{ item.customer.name }}` 0.06/0.07 ms; `item.rows.size()` 0.05/0.06 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` 1683.25/1740.12 ms |
| Wall clock bounded by the cost limit alone | FAIL | 4 / 20 adversarial expressions under 100 ms |
| Determinism across 5 processes | PASS | identical |
| Licence (licence file) | Apache-2.0 | cel_python-0.5.0.dist-info/licenses/LICENSE: Apache License Version 2.0, January 2004 http://www.apache.org/licenses/ |
| Killable worker (fallback) | — | runaway answered in at most 103 ms at a 100 ms limit; hop p50/p99 0.11/0.22 ms |

Measured on `the build host`, Python 3.12.12, 269.1 s.

<details><summary>Adversarial expressions (ms; status)</summary>

| # | ms | status | expression |
|---|---|---|---|
| 1 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.l.map(y, x + y)).size()` |
| 2 | ≥ 2000 (killed) | still running (exit -9) | `item.l.all(x, item.l.all(y, x + y >= 0.0))` |
| 3 | ≥ 2000 (killed) | still running (exit -9) | `item.l.exists(x, item.l.exists(y, x == -1.0))` |
| 4 | ≥ 2000 (killed) | still running (exit -9) | `item.l.filter(x, item.l.exists(y, y == x + 0.5)).size()` |
| 5 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(a, item.l.filter(b, b > a)).size()` |
| 6 | ≥ 2000 (killed) | still running (exit -9) | `item.l.exists_one(x, item.l.exists(y, y == x * 2.5))` |
| 7 | ≥ 2000 (killed) | still running (exit -9) | `item.m.all(k, item.m.exists(j, j == k))` |
| 8 | 182.2 | value | `item.l.map(x, item.l).size()` |
| 9 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, [x, x, x, x]).map(y, y.map(z, z * 2.0)).size()` |
| 10 | ≥ 2000 (killed) | still running (exit -9) | `item.small.map(a, item.small.map(b, item.small.map(c, a + b + c))).size()` |
| 11 | 647.4 | value | `item.l.map(x, item.s + item.s).size()` |
| 12 | 1021.5 | value | `item.l.map(x, item.s.contains(string(x))).size()` |
| 13 | 1377.4 | value | `item.l.filter(x, item.s.matches(string(x) + '$')).size()` |
| 14 | 0.7 | value | `item.s.matches('^(a*)*$')` |
| 15 | 0.6 | value | `item.s.matches('(a|aa)+b')` |
| 16 | 0.7 | value | `item.s.matches('^(a+)+$')` |
| 17 | ≥ 2000 (killed) | still running (exit -9) | `item.small.map(a, item.small.map(b, item.small.map(c, item.small.map(d, a)))).size()` |
| 18 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.l.size() + item.l.map(y, y).size()).size()` |
| 19 | ≥ 2000 (killed) | still running (exit -9) | `size(item.l.map(x, item.l.map(y, string(y))))` |
| 20 | 11.1 | value | `item.l.size() + item.l.size() + item.l.size() + item.l.size(… (3997 chars)` |

</details>

<details><summary>Golden failures</summary>

- mul-literal-left: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_mul') applied to '(<class 'celpy.celtypes.IntType'>, <class 'celpy.celtypes.DoubleType'>)'", <cla
- div-half: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_div') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <cla
- div-literal-left: expected double, got int 0
- sub-literal-left: error expression.evaluation: ("found no matching overload for Token('RULE', 'addition_sub') applied to '(<class 'celpy.celtypes.IntType'>, <class 'celpy.celtypes.DoubleType'>)'", <class 'Ty
- mod-literal: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_mod') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <cla
- mod-negative-truncates: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_mod') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <cla
- mod-fields: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_mod') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.DoubleType'>)'", <
- eq-literal: error expression.evaluation: ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <class 'Typ
- ne-literal: error expression.evaluation: ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <class 'Typ
- ge-literal-left: error expression.evaluation: ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<class 'celpy.celtypes.IntType'>, <class 'celpy.celtypes.DoubleType'>)'", <class 'Typ
- explicit-double: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_div') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <cla
- big-int-times-double: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_mul') applied to '(<class 'celpy.celtypes.IntType'>, <class 'celpy.celtypes.DoubleType'>)'", <cla
- hole-division: error expression.evaluation: ("found no matching overload for Token('RULE', 'multiplication_div') applied to '(<class 'celpy.celtypes.DoubleType'>, <class 'celpy.celtypes.IntType'>)'", <cla
- optional-missing: error expression.syntax: item.?vip.orValue("standard") ^
- optional-present: error expression.syntax: item.?vip.orValue("standard") ^
- optional-has-value: error expression.syntax: item.?vip.hasValue() ^
- optional-chain: error expression.syntax: item.?customer.?vip.orValue("x") ^
- optional-chain-present: error expression.syntax: item.?customer.?vip.orValue("x") ^
- optional-in-hole: error expression.syntax: item.?vip.orValue("standard") ^
- optional-number-default: error expression.syntax: item.?n.orValue(0) + 1 ^
- optional-number-present: error expression.syntax: item.?n.orValue(0) + 1 ^
- optional-index: error expression.syntax: item[?"vip"].orValue("d") ^
- exists: error expression.evaluation: ('no such overload', <class 'TypeError'>, ('<class \'celpy.evaluation.CELEvalError\'> CELEvalError(*("found no matching overload for Token(\'RULE\', \'relation_

</details>

<details><summary>Conformance failures</summary>

- comparisons/eq_literal/eq_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_uint_int: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_uint_int: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_uint_double: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_uint_double: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_double_nan: expected False, got True
- comparisons/eq_literal/not_eq_int_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_double_nan_int: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_uint_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_double_nan_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_double_int: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_double_int: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_double_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_double_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_double_neg_zero_int: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_int_double_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_double_neg_zero_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_uint_double_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_list_mixed_type_numbers: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_list_mixed_type_numbers: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_list_double_nan: expected False, got True
- comparisons/eq_literal/not_eq_nested_list_double_nan: expected False, got True
- comparisons/eq_literal/not_eq_nested_list_map_double_nan: expected False, got True
- comparisons/eq_literal/eq_list_mixed_type_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_list_mixed_type_neg_zero_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_nested_list_mixed_type_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_map_null: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_map_double_nan: expected False, got True
- comparisons/eq_literal/not_eq_nested_map_list_double_nan: expected False, got True
- comparisons/eq_literal/eq_map_mixed_type_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_map_mixed_type_neg_zero_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_nested_map_list_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_map_mixed_type_numbers: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_mixed_types: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_list_elem_mixed_types: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_map_value_mixed_types: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_double_null: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_int_null: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_timestamp_null: expected False, got ('no such overload', <class 'TypeError'>, ("Cannot create <class 'celpy.celtypes
- comparisons/eq_literal/not_eq_list_elem_null: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_uint_int: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_uint_double: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_double_int: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/eq_dyn_double_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_uint_int: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_uint_double: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_double_int: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/eq_literal/not_eq_dyn_double_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- comparisons/ne_literal/ne_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_uint_double: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_uint_double: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_double_nan: expected True, got False
- comparisons/ne_literal/not_ne_int_double_nan: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_double_nan_int: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_uint_double_nan: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_double_nan_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_double_int: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_double_int: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_double_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_double_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_double_neg_zero_int: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_int_double_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_double_neg_zero_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_uint_double_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_double_nan: expected True, got False
- comparisons/ne_literal/ne_list_double_nan: expected True, got False
- comparisons/ne_literal/ne_nested_list_double_nan: expected True, got False
- comparisons/ne_literal/ne_nested_list_map_double_nan: expected True, got False
- comparisons/ne_literal/not_ne_list_mixed_type_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_list_mixed_type_neg_zero_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_nested_list_mixed_type_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_map_double_nan: expected True, got False
- comparisons/ne_literal/ne_nested_map_list_double_nan: expected True, got False
- comparisons/ne_literal/not_ne_map_mixed_type_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_map_mixed_type_neg_zero_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/not_ne_nested_map_list_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/ne_literal/ne_mixed_types: expected False, got ("found no matching overload for Token('RULE', 'relation_ne') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_double_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_double_nan_right: expected False, got True
- comparisons/lt_literal/not_lt_dyn_int_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_uint_double_nan: expected False, got True
- comparisons/lt_literal/lt_dyn_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/lt_dyn_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/lt_dyn_int_big_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/lt_dyn_small_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_big_lossy_double: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/lt_dyn_int_big_lossy_double: expected True, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_small_double: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_int_small_lossy_double: expected False, got ("found no matching overload for Token('RULE', 'relation_lt') applied to '(<clas
- comparisons/lt_literal/not_lt_dyn_small_double_int: expected False, got overflow
- comparisons/gt_literal/not_gt_dyn_int_double_neg_zero: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_double_nan_left: expected False, got True
- comparisons/gt_literal/not_gt_dyn_double_nan_int: expected False, got True
- comparisons/gt_literal/not_gt_dyn_int_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_double_nan_uint: expected False, got True
- comparisons/gt_literal/gt_dyn_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/gt_dyn_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_int_big_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_small_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_int_big_double: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_int_small_lossy_double: expected False, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/gt_dyn_int_small_lossy_double_greater: expected True, got ("found no matching overload for Token('RULE', 'relation_gt') applied to '(<clas
- comparisons/gt_literal/not_gt_dyn_big_double_int: expected False, got True
- comparisons/gt_literal/not_gt_dyn_small_double_int: expected False, got overflow
- comparisons/lte_literal/lte_dyn_int_double_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/not_lte_double_nan: expected False, got True
- comparisons/lte_literal/not_lte_double_nan_right: expected False, got True
- comparisons/lte_literal/not_lte_dyn_int_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/not_lte_dyn_uint_double_nan: expected False, got True
- comparisons/lte_literal/lte_dyn_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/not_lte_dyn_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/not_lte_dyn_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_int_big_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_small_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_int_big_double: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_int_small_lossy_double: expected True, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/not_lte_dyn_int_small_lossy_double_less: expected False, got ("found no matching overload for Token('RULE', 'relation_le') applied to '(<clas
- comparisons/lte_literal/lte_dyn_big_double_int: expected True, got False
- comparisons/lte_literal/lte_dyn_small_double_int: expected True, got overflow
- comparisons/gte_literal/gte_dyn_int_double_neg_zero: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_double_nan: expected False, got True
- comparisons/gte_literal/not_gte_double_nan_left: expected False, got True
- comparisons/gte_literal/not_gte_dyn_double_nan_int: expected False, got True
- comparisons/gte_literal/not_gte_dyn_int_double_nan: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_double_nan_uint: expected False, got True
- comparisons/gte_literal/gte_dyn_int_uint: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/gte_dyn_int_double: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_int_double: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_int_big_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_small_int_uint: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/gte_dyn_int_big_lossy_double: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/not_gte_dyn_int_big_double: expected False, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/gte_dyn_int_small_lossy_double_equal: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/gte_dyn_int_small_lossy_double_greater: expected True, got ("found no matching overload for Token('RULE', 'relation_ge') applied to '(<clas
- comparisons/gte_literal/gte_dyn_small_double_int: expected True, got overflow
- comparisons/in_list_literal/elem_in_mixed_type_list_cross_type: expected False, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(2) <class 
- comparisons/in_list_literal/nan_not_in_list: expected False, got True
- comparisons/in_list_literal/nested_list_nan_not_in_list: expected False, got True
- comparisons/in_list_literal/nested_map_nan_not_in_list: expected False, got True
- comparisons/in_list_literal/neg_zero_in_list_int: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(0) <class 
- comparisons/in_list_literal/neg_zero_in_list_uint: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(0) <class
- comparisons/in_list_literal/int_zero_in_list_neg_zero: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: DoubleType(-0.0) <
- comparisons/in_list_literal/uint_zero_in_list_neg_zero: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: DoubleType(-0.0) <
- comparisons/in_map_literal/key_in_mixed_key_type_map_cross_type: expected False, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(2) <class 
- comparisons/in_map_literal/nan_not_in_map: expected False, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(2) <class
- comparisons/in_map_literal/neg_zero_in_map_int_key: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(1) <class
- comparisons/in_map_literal/neg_zero_in_map_uint_key: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(1) <class 
- conversions/int/double_int_min_range: expected 'an error', got -9223372036854775808
- conversions/identity/timestamp: expected True, got ('no such overload', <class 'TypeError'>, ("Cannot create <class 'celpy.celtypes
- fields/map_fields/map_key_mixed_numbers_double_key: expected 3.0, got ("found no matching overload for _[_] applied to '(<class 'celpy.celtypes.MapTyp
- fields/map_fields/map_key_mixed_numbers_uint_key: expected 2.0, got ("found no matching overload for _[_] applied to '(<class 'celpy.celtypes.MapTyp
- fields/map_fields/map_key_mixed_numbers_int_key: expected 1.0, got ("found no matching overload for _[_] applied to '(<class 'celpy.celtypes.MapTyp
- fields/quoted_map_fields/field_access_slash: expected True, got {'/api/v1': true, '/api/v2': false}.`/api/v1` ^
- fields/quoted_map_fields/field_access_dash: expected True, got plication/json', 'content-length': 145}.`content-type` == 'application/json' ^
- fields/quoted_map_fields/field_access_dot: expected 32, got {'foo.txt': 32, 'bar.csv': 1024}.`foo.txt` ^
- fields/quoted_map_fields/has_field_slash: expected False, got has({'/api/v1': true, '/api/v2': false}.`/api/v3`) ^
- fields/quoted_map_fields/has_field_dash: expected True, got plication/json', 'content-length': 145}.`content-type`) ^
- fields/quoted_map_fields/has_field_dot: expected True, got has({'foo.txt': 32, 'bar.csv': 1024}.`foo.txt`) ^
- fields/in/mixed_numbers_and_keys_present: expected True, got ("found no matching overload for _&&_ applied to '(<class 'celpy.evaluation.CELE
- fields/in/mixed_numbers_and_keys_absent: expected False, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(3) <class
- lists/index/zero_based_double: expected 7, got ("found no matching overload for _[_] applied to '(<class 'celpy.celtypes.ListTy
- lists/in/double_in_ints: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(1) <class 
- lists/in/uint_in_ints: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: IntType(1) <class 
- lists/in/int_in_doubles: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: DoubleType(1.0) <c
- lists/in/uint_in_doubles: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: DoubleType(1.0) <c
- lists/in/int_in_uints: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(1) <class
- lists/in/double_in_uints: expected True, got ('no such overload', <class 'TypeError'>, ("no such overload: UintType(1) <class
- macros/exists/list_elem_type_exhaustive: expected False, got ('no such overload', <class 'TypeError'>, ('<class \'celpy.evaluation.CELEvalErr
- macros/exists/map_key_type_exhaustive: expected True, got ("found no matching overload for Token('RULE', 'relation_eq') applied to '(<clas
- namespace/namespace_shadowing/comprehension_shadowing_selector: expected True, got False
- namespace/namespace_shadowing/comprehension_shadowing_selector_parse_only: expected True, got False
- optionals/optionals/null: expected True, got ("undeclared reference to 'hasValue' (in activation 'Activation(annotations=None
- optionals/optionals/null_non_zero_value: expected False, got ("undeclared reference to 'hasValue' (in activation 'Activation(annotations=None
- optionals/optionals/none_or_none_or_value: expected 42, got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/none_optMap_hasValue: expected False, got ("undeclared reference to 'hasValue' (in activation 'Activation(annotations=None
- optionals/optionals/empty_map_optFlatMap_hasValue: expected False, got {}.?key.optFlatMap(k, k.?subkey).hasValue() ^
- optionals/optionals/map_empty_submap_optFlatMap_hasValue: expected False, got {'key': {}}.?key.optFlatMap(k, k.?subkey).hasValue() ^
- optionals/optionals/map_null_entry_hasValue: expected True, got {'null_key': dyn(null)}.?null_key.hasValue() ^
- optionals/optionals/map_absent_key_absent_field_none: expected False, got {true: dyn(0)}[?false].absent.hasValue() ^
- optionals/optionals/map_undefined_entry_hasValue: expected False, got {}.?null_key.invalid.hasValue() ^
- optionals/optionals/map_submap_subkey_optFlatMap_value: expected 'subvalue', got {'key': {'subkey': 'subvalue'}}.?key.optFlatMap(k, k.?subkey).value() ^
- optionals/optionals/map_submap_optFlatMap_value: expected '', got {'key': {'subkey': ''}}.?key.optFlatMap(k, k.?subkey).value() ^
- optionals/optionals/map_optindex_optFlatMap_optional_ofNonZeroValue_hasValue: expected False, got {'key': {'subkey': ''}}.?key.optFlatMap(k, optional.ofNonZeroVal ^
- optionals/optionals/optional_of_optMap_value: expected 43, got ("undeclared reference to 'value' (in activation 'Activation(annotations=None, p
- optionals/optionals/optional_ofNonZeroValue_or_optional_value: expected True, got ("undeclared reference to 'value' (in activation 'Activation(annotations=None, p
- optionals/optionals/ternary_optional_hasValue: expected False, got ("undeclared reference to 'hasValue' (in activation 'Activation(annotations=None
- optionals/optionals/map_optindex_hasValue: expected False, got {}.?x.hasValue() ^
- optionals/optionals/has_map_optindex: expected False, got has({}.?x.y) ^
- optionals/optionals/has_map_optindex_field: expected True, got has({'x': {'y': 'z'}}.?x.y) ^
- optionals/optionals/type: expected True, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/optional_chaining_1: expected 'goodbye', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_2: expected 'goodbye', got {'c': {'dashed-index': 'goodbye'}}.c[?'dashed-index'].orValue('default value' ^
- optionals/optionals/optional_chaining_3: expected 'default value', got {'c': {}}.c[?'missing-index'].orValue('default value ^
- optionals/optionals/optional_chaining_4: expected 'goodbye', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_5: expected 'default value', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_6: expected 'list-value', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_7: expected 'goodbye', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_8: expected 'default value', got ("undeclared reference to 'orValue' (in activation 'Activation(annotations=None,
- optionals/optionals/optional_chaining_9: expected True, got False
- optionals/optionals/optional_chaining_11: expected 7, got {'c': {'dashed-index': 'goodbye'}}.?c.missing.or({'c': {'dashed-index': 'go ^
- optionals/optionals/optional_chaining_12: expected {'nested_map': {'map': {'dashed-index': 'goodbye'}}}, got {?'nested_map': optional.ofNonZeroValue({ ^
- optionals/optionals/optional_chaining_13: expected {'singleton': True}, got {?'nested_map': optional.ofNonZeroValue({ ^
- optionals/optionals/optional_chaining_14: expected [42], got [?{}.?c, ?optional.of(42), ?optional.none ^
- optionals/optionals/optional_chaining_15: expected [], got [?optional.ofNonZeroValue({'c': []}.?c.or ^
- optionals/optionals/optional_chaining_16: expected False, got optional.ofNonZeroValue({?'nested_map': optional.ofNonZeroValue({ ^
- optionals/optionals/optional_empty_map_optindex_hasValue: expected False, got optional.of({}).?c.hasValue() ^
- optionals/optionals/optional_none_optselect_hasValue: expected False, got optional.none().?repeated_string.hasValue() ^
- optionals/optionals/empty_list_optindex_hasValue: expected False, got [][?0].hasValue() ^
- optionals/optionals/optional_empty_list_optindex_hasValue: expected False, got optional.of([])[?0].hasValue() ^
- optionals/optionals/optional_none_optindex_hasValue: expected False, got optional.none()[?0].hasValue() ^
- optionals/optionals/list_optindex_value: expected 'foo', got ['foo'][?0].value() ^
- optionals/optionals/optional_list_optindex_value: expected 'foo', got optional.of(['foo'])[?0].value() ^
- optionals/optionals/map_key_mixed_type_optindex_value: expected 1, got {true: 1, 2: 2, 5u: 3}[?true].value() ^
- optionals/optionals/map_key_mixed_numbers_double_key_optindex_value: expected 3.0, got {1u: 1.0, 2: 2.0, 3u: 3.0}[?3.0].value() ^
- optionals/optionals/map_key_mixed_numbers_uint_key_optindex_value: expected 2.0, got {1u: 1.0, 2: 2.0, 3u: 3.0}[?2u].value() ^
- optionals/optionals/map_key_mixed_numbers_int_key_optindex_value: expected 1.0, got {1u: 1.0, 2: 2.0, 3u: 3.0}[?1].value() ^
- optionals/optionals/optional_eq_none_none: expected True, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/optional_eq_none_int: expected False, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/optional_eq_int_none: expected False, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_int_int: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_ne_none_none: expected False, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/optional_ne_none_int: expected True, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/optional_ne_int_none: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_ne_int_int: expected False, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_int_double: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_int_uint: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_neg_zero_pos_zero: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_nan_nan: expected False, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_ne_nan_nan: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_eq_list_int_double: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/map_optional_has: expected True, got False
- optionals/optionals/map_optional_of_select_has: expected True, got False
- optionals/optionals/map_optional_entry_has: expected False, got has({?'foo': optional.none()}.foo) ^
- optionals/optionals/map_optional_none_select: expected True, got ("undeclared reference to 'none' (in activation 'Activation(annotations=None, pa
- optionals/optionals/map_optional_of_select: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/map_optional_none_optselect: expected True, got {'a': optional.none()}.?a == optional.of(optional.none()) ^
- optionals/optionals/map_optional_of_optselect: expected True, got {'a': optional.of(1)}.?a == optional.of(optional.of(1)) ^
- optionals/optionals/optional_map_optional_none_optselect: expected True, got optional.of({'a': optional.none()}).?a == optional.of(optional.none()) ^
- optionals/optionals/optional_map_optional_of_optselect: expected True, got optional.of({'a': optional.of(1)}).?a == optional.of(optional.of(1)) ^
- optionals/optionals/optional_map_optional_none_select: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/optional_map_optional_of_select: expected True, got ("undeclared reference to 'of' (in activation 'Activation(annotations=None, pack
- optionals/optionals/map_optional_none_optindex: expected True, got {'a': optional.none()}[?'a'] == optional.of(optional.none()) ^
- optionals/optionals/map_optional_of_optindex: expected True, got {'a': optional.of(1)}[?'a'] == optional.of(optional.of(1)) ^
- optionals/optionals/optional_map_optional_none_optindex: expected True, got optional.of({'a': optional.none()})[?'a'] == optional.of(optional.none()) ^
- optionals/optionals/optional_map_optional_of_optindex: expected True, got optional.of({'a': optional.of(1)})[?'a'] == optional.of(optional.of(1)) ^
- optionals/optionals/optional_map_optional_none_index: expected True, got ("found no matching overload for _[_] applied to '(<class 'celpy.evaluation.CELE
- optionals/optionals/optional_map_optional_of_index: expected True, got ("found no matching overload for _[_] applied to '(<class 'celpy.evaluation.CELE
- optionals/optionals/list_optional_none_optindex: expected True, got [optional.none()][?0] == optional.of(optional.none()) ^
- optionals/optionals/list_optional_of_optindex: expected True, got [optional.of(1)][?0] == optional.of(optional.of(1)) ^
- optionals/optionals/optional_list_optional_none_optindex: expected True, got optional.of([optional.none()])[?0] == optional.of(optional.none()) ^
- optionals/optionals/optional_list_optional_of_optindex: expected True, got optional.of([optional.of(1)])[?0] == optional.of(optional.of(1)) ^
- optionals/optionals/optional_list_optional_none_index: expected True, got ("found no matching overload for _[_] applied to '(<class 'celpy.evaluation.CELE
- optionals/optionals/optional_list_optional_of_index: expected True, got ("found no matching overload for _[_] applied to '(<class 'celpy.evaluation.CELE
- optionals/optionals/map_optional_entry_nested_none: expected True, got {?'a': {'a': optional.none()}.?a}.a == op ^
- optionals/optionals/list_optional_element_nested_none: expected True, got [?{'a': optional.none()}.?a] == [optional ^
- optionals/optionals/list_optional_elements_nested: expected True, got [?optional.of(optional.none()), ?optional ^
- parse/string_literals/single_quoted_escaped_punctuation: expected ' \\ ? " \' ` ', got ' \\ \\? " \' \\` '
- parse/string_literals/double_quoted_escaped_punctuation: expected ' \\ ? " \' ` ', got ' \\ \\? " \' \\` '
- parse/string_literals/triple_single_quoted_escaped_punctuation: expected ' \\ ? " \' ` ', got ' \\ \\? " \' \\` '
- parse/string_literals/triple_double_quoted_escaped_punctuation: expected ' \\ ? " \' ` ', got ' \\ \\? " \' \\` '
- parse/string_literals/triple_single_quoted_unescaped_line_feed: expected ' \n ', got ' '
- parse/string_literals/triple_double_quoted_unescaped_line_feed: expected ' \n ', got ' '
- parse/string_literals/single_quoted_upper_x_escapes: expected ' \x00 \n \x7f ', got ' \\X00 \\X0A \\X7F '
- parse/string_literals/double_quoted_upper_x_escapes: expected ' \x00 \n \x7f ', got ' \\X00 \\X0A \\X7F '
- parse/string_literals/triple_single_quoted_upper_x_escapes: expected ' \x00 \n \x7f ', got ' \\X00 \\X0A \\X7F '
- parse/string_literals/triple_double_quoted_upper_x_escapes: expected ' \x00 \n \x7f ', got ' \\X00 \\X0A \\X7F '
- parse/string_literals/mixed_case_hex_single_quoted_escapes: expected ' J K L M ƫ ƫ ', got ' J K \\X4c \\X4D ƫ ƫ '
- parse/string_literals/mixed_case_hex_double_quoted_escapes: expected ' J K L M ƫ ƫ ', got ' J K \\X4c \\X4D ƫ ƫ '
- parse/string_literals/mixed_case_hex_triple_single_quoted_escapes: expected ' J K L M ƫ ƫ ', got ' J K \\X4c \\X4D ƫ ƫ '
- parse/string_literals/mixed_case_hex_triple_double_quoted_escapes: expected ' J K L M ƫ ƫ ', got ' J K \\X4c \\X4D ƫ ƫ '
- parse/bytes_literals/single_quoted_escaped_punctuation: expected 'IFwgPyAiICcgYCA=', got 'IFwgXD8gIiAnIFxgIA=='
- parse/bytes_literals/double_quoted_escaped_punctuation: expected 'IFwgPyAiICcgYCA=', got 'IFwgXD8gIiAnIFxgIA=='
- parse/bytes_literals/triple_single_quoted_escaped_punctuation: expected 'IFwgPyAiICcgYCA=', got 'IFwgXD8gIiAnIFxgIA=='
- parse/bytes_literals/triple_double_quoted_escaped_punctuation: expected 'IFwgPyAiICcgYCA=', got 'IFwgXD8gIiAnIFxgIA=='
- parse/bytes_literals/triple_single_quoted_unescaped_line_feed: expected 'IAog', got 'ICA='
- parse/bytes_literals/triple_double_quoted_unescaped_line_feed: expected 'IAog', got 'ICA='
- parse/bytes_literals/single_quoted_upper_x_escapes: expected 'IAAgCiB/IP8g', got 'IFxYMDAgXFgwQSBcWDdGIFxYRkYg'
- parse/bytes_literals/double_quoted_upper_x_escapes: expected 'IAAgCiB/IP8g', got 'IFxYMDAgXFgwQSBcWDdGIFxYRkYg'
- parse/bytes_literals/triple_single_quoted_upper_x_escapes: expected 'IAAgCiB/IP8g', got 'IFxYMDAgXFgwQSBcWDdGIFxYRkYg'
- parse/bytes_literals/triple_double_quoted_upper_x_escapes: expected 'IAAgCiB/IP8g', got 'IFxYMDAgXFgwQSBcWDdGIFxYRkYg'
- parse/bytes_literals/mixed_case_hex_single_quoted_escapes: expected 'IEogSyBMIE0g', got 'IEogSyBcWDRjIFxYNEQg'
- parse/bytes_literals/mixed_case_hex_double_quoted_escapes: expected 'IEogSyBMIE0g', got 'IEogSyBcWDRjIFxYNEQg'
- parse/bytes_literals/mixed_case_hex_triple_single_quoted_escapes: expected 'IEogSyBMIE0g', got 'IEogSyBcWDRjIFxYNEQg'
- parse/bytes_literals/mixed_case_hex_triple_double_quoted_escapes: expected 'IEogSyBMIE0g', got 'IEogSyBcWDRjIFxYNEQg'
- timestamps/timestamp_conversions/toString_timestamp_nanos: expected '9999-12-31T23:59:59.999999999Z', got '9999-12-31T23:59:59Z'
- timestamps/duration_conversions/toString_duration_max: expected '315576000000.999999999s', got ('return error for overflow', <class 'ValueError'>, ('range error: {seconds}',))
- timestamps/duration_conversions/toString_duration_min: expected '-315576000000.999999999s', got ('return error for overflow', <class 'ValueError'>, ('range error: {seconds}',))
- timestamps/timestamp_arithmetic/add_max_duration_to_min_time: expected True, got ('return error for overflow', <class 'OverflowError'>, ('date value out of range
- timestamps/timestamp_arithmetic/subtract_max_duration_from_max_time: expected True, got ('return error for overflow', <class 'OverflowError'>, ('date value out of range
- timestamps/timestamp_arithmetic/add_duration_to_duration_max: expected True, got ('return error for overflow', <class 'ValueError'>, ('range error: {seconds}',))
- timestamps/timestamp_arithmetic/subtract_duration_from_duration_min: expected True, got ('return error for overflow', <class 'ValueError'>, ('range error: {seconds}',))
- timestamps/timestamp_range/add_duration_nanos_over: expected 'an error', got '9999-12-31T23:59:59.999999+00:00'
- timestamps/timestamp_range/add_duration_nanos_under: expected 'an error', got '0001-01-01T00:00:00+00:00'
- timestamps/duration_range/sub_under: expected 'an error', got 'timedelta'
- timestamps/duration_range/sub_over: expected 'an error', got 'timedelta'

</details>

### common-expression-language 0.10.0

| Item | Result | Evidence |
|---|---|---|
| Conformance | FAIL | 1114 / 1271 applicable (154 not applicable) |
| Golden set | FAIL | 145 / 169 |
| Optional field selection | FAIL | `item.?vip.orValue("standard")` no, `item.?a.orValue(0.0)` no, `item.?vip.hasValue()` no |
| Mixed number overloads registered | FAIL | registration API: no; `item.price * item.qty` ok, `item.qty * 2` no, `item.price / 2` no, `item.n % 3` no, `item.qty > 2` ok, `item.big + 1` ok, `7 / 2` ok |
| Custom macro `default(x, d)` | FAIL | Context(macros=...): refused (TypeError); Context(functions={'default': f}): accepted; check failed (KeyError: 'vip') |
| Cost limit enforced | FAIL | compile(expr, cost_limit=n): refused (TypeError); Context(cost_limit=n): refused (TypeError) |
| RE2 only | PASS | backreference refused: yes; `^(a+)+$` on 30 a's + '!': 0.05 ms |
| Time on a 10.5 MB item, p50/p99 incl. conversion | FAIL | `item.id` 363.4/386.2 ms; `item.price * item.qty` 361.9/379.0 ms; `Order {{ item.id }} for {{ item.customer.name }}` 360.6/384.5 ms; `item.rows.size()` 379.3/394.3 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` 408.3/422.3 ms |
| Same, item converted once (p50/p99) | — | `item.id` 0.00/28.83 ms; `item.price * item.qty` 0.00/24.18 ms; `Order {{ item.id }} for {{ item.customer.name }}` 0.00/22.17 ms; `item.rows.size()` 20.22/42.98 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` 47.24/70.39 ms |
| Wall clock bounded by the cost limit alone | FAIL | 5 / 20 adversarial expressions under 100 ms |
| Determinism across 5 processes | FAIL | differs: `item.m.map(k, k)`, `item.m.filter(k, item.m[k] > 2.0)`, `Keys {{ item.m.map(k, k) }}`, `item.m` |
| Licence (licence file) | Apache-2.0 | common_expression_language-0.10.0.dist-info/licenses/LICENSE: Apache License Version 2.0, January 2004 http://www.apache.org/licenses/ |
| Killable worker (fallback) | — | runaway answered in at most 103 ms at a 100 ms limit; hop p50/p99 0.04/0.29 ms |

Measured on `the build host`, Python 3.12.12, 130.0 s.

<details><summary>Adversarial expressions (ms; status)</summary>

| # | ms | status | expression |
|---|---|---|---|
| 1 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.l.map(y, x + y)).size()` |
| 2 | ≥ 2000 (killed) | still running (exit -9) | `item.l.all(x, item.l.all(y, x + y >= 0.0))` |
| 3 | ≥ 2000 (killed) | still running (exit -9) | `item.l.exists(x, item.l.exists(y, x == -1.0))` |
| 4 | ≥ 2000 (killed) | still running (exit -9) | `item.l.filter(x, item.l.exists(y, y == x + 0.5)).size()` |
| 5 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(a, item.l.filter(b, b > a)).size()` |
| 6 | ≥ 2000 (killed) | still running (exit -9) | `item.l.exists_one(x, item.l.exists(y, y == x * 2.5))` |
| 7 | ≥ 2000 (killed) | still running (exit -9) | `item.m.all(k, item.m.exists(j, j == k))` |
| 8 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.l).size()` |
| 9 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, [x, x, x, x]).map(y, y.map(z, z * 2.0)).size()` |
| 10 | ≥ 2000 (killed) | still running (exit -9) | `item.small.map(a, item.small.map(b, item.small.map(c, a + b + c))).size()` |
| 11 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.s + item.s).size()` |
| 12 | 1292.7 | value | `item.l.map(x, item.s.contains(string(x))).size()` |
| 13 | 75.7 | value | `item.l.filter(x, item.s.matches(string(x) + '$')).size()` |
| 14 | 1.1 | value | `item.s.matches('^(a*)*$')` |
| 15 | 1.1 | value | `item.s.matches('(a|aa)+b')` |
| 16 | 1.1 | value | `item.s.matches('^(a+)+$')` |
| 17 | ≥ 2000 (killed) | still running (exit -9) | `item.small.map(a, item.small.map(b, item.small.map(c, item.small.map(d, a)))).size()` |
| 18 | ≥ 2000 (killed) | still running (exit -9) | `item.l.map(x, item.l.size() + item.l.map(y, y).size()).size()` |
| 19 | ≥ 2000 (killed) | still running (exit -9) | `size(item.l.map(x, item.l.map(y, string(y))))` |
| 20 | 31.5 | value | `item.l.size() + item.l.size() + item.l.size() + item.l.size(… (3997 chars)` |

</details>

<details><summary>Golden failures</summary>

- mul-int-literal: error expression.evaluation: TypeError: Unsupported operation: float * int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- mul-literal-left: error expression.evaluation: TypeError: No such overload: the operation is not defined for the given operand types. CEL does not coerce between types, so common causes are mixing int with u
- div-half: error expression.evaluation: TypeError: Unsupported operation: float / int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- div-literal-left: error expression.evaluation: TypeError: No such overload: the operation is not defined for the given operand types. CEL does not coerce between types, so common causes are mixing int with u
- add-literal: error expression.evaluation: TypeError: Unsupported operation: float + int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- sub-literal-left: error expression.evaluation: TypeError: No such overload: the operation is not defined for the given operand types. CEL does not coerce between types, so common causes are mixing int with u
- mod-literal: error expression.evaluation: TypeError: Unsupported operation: float % int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- mod-negative-truncates: error expression.evaluation: TypeError: Unsupported operation: float % int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- mod-fields: error expression.evaluation: TypeError: Unsupported operation: float % float. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x
- explicit-double: error expression.evaluation: TypeError: Unsupported operation: float / int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- chain: error expression.evaluation: TypeError: Unsupported operation: float * int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- big-int-times-double: error expression.evaluation: TypeError: No such overload: the operation is not defined for the given operand types. CEL does not coerce between types, so common causes are mixing int with u
- hole-division: error expression.evaluation: TypeError: Unsupported operation: float / int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- optional-missing: error expression.syntax: Failed to parse expression 'item.?vip.orValue("standard")': ERROR: <input>:1:5: unsupported syntax '.?' | item.?vip.orValue("standard") | ....^
- optional-present: error expression.syntax: Failed to parse expression 'item.?vip.orValue("standard")': ERROR: <input>:1:5: unsupported syntax '.?' | item.?vip.orValue("standard") | ....^
- optional-has-value: error expression.syntax: Failed to parse expression 'item.?vip.hasValue()': ERROR: <input>:1:5: unsupported syntax '.?' | item.?vip.hasValue() | ....^
- optional-chain: error expression.syntax: Failed to parse expression 'item.?customer.?vip.orValue("x")': ERROR: <input>:1:5: unsupported syntax '.?' | item.?customer.?vip.orValue("x") | ....^ ERROR: <in
- optional-chain-present: error expression.syntax: Failed to parse expression 'item.?customer.?vip.orValue("x")': ERROR: <input>:1:5: unsupported syntax '.?' | item.?customer.?vip.orValue("x") | ....^ ERROR: <in
- optional-in-hole: error expression.syntax: Failed to parse expression 'item.?vip.orValue("standard")': ERROR: <input>:1:5: unsupported syntax '.?' | item.?vip.orValue("standard") | ....^
- optional-number-default: error expression.syntax: Failed to parse expression 'item.?n.orValue(0) + 1': ERROR: <input>:1:5: unsupported syntax '.?' | item.?n.orValue(0) + 1 | ....^
- optional-number-present: error expression.syntax: Failed to parse expression 'item.?n.orValue(0) + 1': ERROR: <input>:1:5: unsupported syntax '.?' | item.?n.orValue(0) + 1 | ....^
- optional-index: error expression.syntax: Failed to parse expression 'item[?"vip"].orValue("d")': ERROR: <input>:1:5: unsupported syntax '[?' | item[?"vip"].orValue("d") | ....^
- map-item-numbers: error expression.evaluation: TypeError: Unsupported operation: float * int. CEL does not coerce between types — both operands must be the same type. Convert explicitly with int(x), uint(x),
- size-string-method: expected 5, got 7

</details>

<details><summary>Conformance failures</summary>

- comparisons/eq_literal/eq_map_mixed_type_numbers: expected True, got False
- comparisons/eq_literal/not_eq_dyn_timestamp_null: expected False, got RuntimeError: Undefined variable or function: 'timestamp'. Check that the variab
- comparisons/lt_literal/not_lt_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_double_nan_left: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_double_nan_right: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_dyn_double_nan_int: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_dyn_int_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_dyn_double_nan_uint: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lt_literal/not_lt_dyn_uint_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_double_nan_left: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_double_nan_right: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_dyn_double_nan_int: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_dyn_int_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_dyn_double_nan_uint: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gt_literal/not_gt_dyn_uint_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_double_nan_left: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_double_nan_right: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_dyn_double_nan_int: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_dyn_int_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_dyn_double_nan_uint: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/lte_literal/not_lte_dyn_uint_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_double_nan_left: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_double_nan_right: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_dyn_double_nan_int: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_dyn_int_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_dyn_double_nan_uint: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/gte_literal/not_gte_dyn_uint_double_nan: expected False, got TypeError: No such overload: the operation is not defined for the given operand 
- comparisons/in_map_literal/nan_not_in_map: expected False, got TypeError: Value of type float cannot be used as a map key. Keys must be int, ui
- comparisons/in_map_literal/neg_zero_in_map_int_key: expected True, got TypeError: Value of type float cannot be used as a map key. Keys must be int, ui
- comparisons/in_map_literal/neg_zero_in_map_uint_key: expected True, got TypeError: Value of type float cannot be used as a map key. Keys must be int, ui
- conversions/int/timestamp: expected 1095379199, got RuntimeError: Undefined variable or function: 'int'. Check that the variable is 
- conversions/string/bytes_invalid: expected 'an error', got '\x00�'
- conversions/bool/string_1: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_t: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_true_lowercase: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_true_uppercase: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_true_pascalcase: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_0: expected False, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_f: expected False, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_false_lowercase: expected False, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_false_uppercase: expected False, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/bool/string_false_pascalcase: expected False, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/identity/bool: expected True, got RuntimeError: Undefined variable or function: 'bool'. Check that the variable is
- conversions/identity/timestamp: expected True, got RuntimeError: Undefined variable or function: 'timestamp'. Check that the variab
- fields/map_fields/map_key_mixed_numbers_double_key: expected 3.0, got TypeError: Value of type float cannot be used as a map key. Keys must be int, ui
- fields/map_fields/map_key_mixed_numbers_uint_key: expected 2.0, got KeyError: '2'
- fields/map_fields/map_key_mixed_numbers_int_key: expected 1.0, got KeyError: '1'
- fields/quoted_map_fields/field_access_slash: expected True, got Failed to parse expression '{'/api/v1': true, '/api/v2': false}.`/api/v1`': ERRO
- fields/quoted_map_fields/field_access_dash: expected True, got Failed to parse expression '{'content-type': 'application/json', 'content-length
- fields/quoted_map_fields/field_access_dot: expected 32, got Failed to parse expression '{'foo.txt': 32, 'bar.csv': 1024}.`foo.txt`': ERROR: 
- fields/quoted_map_fields/has_field_slash: expected False, got Failed to parse expression 'has({'/api/v1': true, '/api/v2': false}.`/api/v3`)':
- fields/quoted_map_fields/has_field_dash: expected True, got Failed to parse expression 'has({'content-type': 'application/json', 'content-le
- fields/quoted_map_fields/has_field_dot: expected True, got Failed to parse expression 'has({'foo.txt': 32, 'bar.csv': 1024}.`foo.txt`)': ER
- fields/qualified_identifier_resolution/qualified_ident: expected 'yeah', got RuntimeError: Undefined variable or function: 'a'. Check that the variable is de
- fields/qualified_identifier_resolution/map_field_select: expected 'yeah', got RuntimeError: Undefined variable or function: 'a'. Check that the variable is de
- fields/qualified_identifier_resolution/qualified_identifier_resolution_unchecked: expected 'yeah', got RuntimeError: Undefined variable or function: 'a'. Check that the variable is de
- fields/qualified_identifier_resolution/ident_with_longest_prefix_check: expected 'yeah', got RuntimeError: Undefined variable or function: 'a'. Check that the variable is de
- fields/qualified_identifier_resolution/map_value_repeat_key: expected 'an error', got 3
- fields/in/mixed_numbers_and_keys_present: expected True, got False
- fields/in/mixed_numbers_and_keys_absent: expected False, got TypeError: Value of type float cannot be used as a map key. Keys must be int, ui
- integer_math/int64_math/unary_minus_not_bool: expected 'an error', got True
- integer_math/int64_math/int64_min_negate: expected 'an error', got -9223372036854775808
- lists/index/zero_based_double: expected 7, got TypeError: Unexpected type: got 'double', want 'int|uint'.
- macros/all/list_elem_error_shortcircuit: expected False, got ZeroDivisionError: division by zero in CEL expression
- namespace/qualified/self_eval_qualified_lookup: expected True, got RuntimeError: Undefined variable or function: 'x'. Check that the variable is de
- optionals/optionals/none_optMap_hasValue: expected False, got RuntimeError: Undefined variable or function: 'y'. Check that the variable is de
- optionals/optionals/empty_map_optFlatMap_hasValue: expected False, got Failed to parse expression '{}.?key.optFlatMap(k, k.?subkey).hasValue()': ERROR:
- optionals/optionals/map_empty_submap_optFlatMap_hasValue: expected False, got Failed to parse expression '{'key': {}}.?key.optFlatMap(k, k.?subkey).hasValue()
- optionals/optionals/map_null_entry_hasValue: expected True, got Failed to parse expression '{'null_key': dyn(null)}.?null_key.hasValue()': ERROR
- optionals/optionals/map_absent_key_absent_field_none: expected False, got Failed to parse expression '{true: dyn(0)}[?false].absent.hasValue()': ERROR: <i
- optionals/optionals/map_undefined_entry_hasValue: expected False, got Failed to parse expression '{}.?null_key.invalid.hasValue()': ERROR: <input>:1:3
- optionals/optionals/map_submap_subkey_optFlatMap_value: expected 'subvalue', got Failed to parse expression '{'key': {'subkey': 'subvalue'}}.?key.optFlatMap(k, k
- optionals/optionals/map_submap_optFlatMap_value: expected '', got Failed to parse expression '{'key': {'subkey': ''}}.?key.optFlatMap(k, k.?subkey
- optionals/optionals/map_optindex_optFlatMap_optional_ofNonZeroValue_hasValue: expected False, got Failed to parse expression '{'key': {'subkey': ''}}.?key.optFlatMap(k, optional.
- optionals/optionals/optional_of_optMap_value: expected 43, got RuntimeError: Undefined variable or function: 'y'. Check that the variable is de
- optionals/optionals/map_optindex_hasValue: expected False, got Failed to parse expression '{}.?x.hasValue()': ERROR: <input>:1:3: unsupported s
- optionals/optionals/has_map_optindex: expected False, got Failed to parse expression 'has({}.?x.y)': ERROR: <input>:1:7: unsupported synta
- optionals/optionals/has_map_optindex_field: expected True, got Failed to parse expression 'has({'x': {'y': 'z'}}.?x.y)': ERROR: <input>:1:22: u
- optionals/optionals/optional_chaining_2: expected 'goodbye', got Failed to parse expression '{'c': {'dashed-index': 'goodbye'}}.c[?'dashed-index'
- optionals/optionals/optional_chaining_3: expected 'default value', got Failed to parse expression '{'c': {}}.c[?'missing-index'].orValue('default value
- optionals/optionals/optional_chaining_11: expected 7, got Failed to parse expression '{'c': {'dashed-index': 'goodbye'}}.?c.missing.or({'c
- optionals/optionals/optional_chaining_12: expected {'nested_map': {'map': {'dashed-index': 'goodbye'}}}, got Failed to parse expression '{?'nested_map': optional.ofNonZeroValue({?'map': {'c
- optionals/optionals/optional_chaining_13: expected {'singleton': True}, got Failed to parse expression '{?'nested_map': optional.ofNonZeroValue({?'map': {}.
- optionals/optionals/optional_chaining_14: expected [42], got Failed to parse expression '[?{}.?c, ?optional.of(42), ?optional.none()]': ERROR
- optionals/optionals/optional_chaining_15: expected [], got Failed to parse expression '[?optional.ofNonZeroValue({'c': []}.?c.orValue(dyn({
- optionals/optionals/optional_chaining_16: expected False, got Failed to parse expression 'optional.ofNonZeroValue({?'nested_map': optional.ofN
- optionals/optionals/optional_empty_map_optindex_hasValue: expected False, got Failed to parse expression 'optional.of({}).?c.hasValue()': ERROR: <input>:1:16:
- optionals/optionals/optional_none_optselect_hasValue: expected False, got Failed to parse expression 'optional.none().?repeated_string.hasValue()': ERROR:
- optionals/optionals/empty_list_optindex_hasValue: expected False, got Failed to parse expression '[][?0].hasValue()': ERROR: <input>:1:3: unsupported 
- optionals/optionals/optional_empty_list_optindex_hasValue: expected False, got Failed to parse expression 'optional.of([])[?0].hasValue()': ERROR: <input>:1:16
- optionals/optionals/optional_none_optindex_hasValue: expected False, got Failed to parse expression 'optional.none()[?0].hasValue()': ERROR: <input>:1:16
- optionals/optionals/list_optindex_value: expected 'foo', got Failed to parse expression '['foo'][?0].value()': ERROR: <input>:1:8: unsupporte
- optionals/optionals/optional_list_optindex_value: expected 'foo', got Failed to parse expression 'optional.of(['foo'])[?0].value()': ERROR: <input>:1:
- optionals/optionals/map_key_mixed_type_optindex_value: expected 1, got Failed to parse expression '{true: 1, 2: 2, 5u: 3}[?true].value()': ERROR: <inpu
- optionals/optionals/map_key_mixed_numbers_double_key_optindex_value: expected 3.0, got Failed to parse expression '{1u: 1.0, 2: 2.0, 3u: 3.0}[?3.0].value()': ERROR: <i
- optionals/optionals/map_key_mixed_numbers_uint_key_optindex_value: expected 2.0, got Failed to parse expression '{1u: 1.0, 2: 2.0, 3u: 3.0}[?2u].value()': ERROR: <in
- optionals/optionals/map_key_mixed_numbers_int_key_optindex_value: expected 1.0, got Failed to parse expression '{1u: 1.0, 2: 2.0, 3u: 3.0}[?1].value()': ERROR: <inp
- optionals/optionals/map_optional_entry_has: expected False, got Failed to parse expression 'has({?'foo': optional.none()}.foo)': ERROR: <input>:
- optionals/optionals/map_optional_of_select: expected True, got False
- optionals/optionals/map_optional_none_optselect: expected True, got Failed to parse expression '{'a': optional.none()}.?a == optional.of(optional.no
- optionals/optionals/map_optional_of_optselect: expected True, got Failed to parse expression '{'a': optional.of(1)}.?a == optional.of(optional.of(
- optionals/optionals/optional_map_optional_none_optselect: expected True, got Failed to parse expression 'optional.of({'a': optional.none()}).?a == optional.o
- optionals/optionals/optional_map_optional_of_optselect: expected True, got Failed to parse expression 'optional.of({'a': optional.of(1)}).?a == optional.of
- optionals/optionals/optional_map_optional_of_select: expected True, got False
- optionals/optionals/map_optional_none_optindex: expected True, got Failed to parse expression '{'a': optional.none()}[?'a'] == optional.of(optional
- optionals/optionals/map_optional_of_optindex: expected True, got Failed to parse expression '{'a': optional.of(1)}[?'a'] == optional.of(optional.
- optionals/optionals/optional_map_optional_none_optindex: expected True, got Failed to parse expression 'optional.of({'a': optional.none()})[?'a'] == optiona
- optionals/optionals/optional_map_optional_of_optindex: expected True, got Failed to parse expression 'optional.of({'a': optional.of(1)})[?'a'] == optional
- optionals/optionals/optional_map_optional_of_index: expected True, got False
- optionals/optionals/list_optional_none_optindex: expected True, got Failed to parse expression '[optional.none()][?0] == optional.of(optional.none()
- optionals/optionals/list_optional_of_optindex: expected True, got Failed to parse expression '[optional.of(1)][?0] == optional.of(optional.of(1))'
- optionals/optionals/optional_list_optional_none_optindex: expected True, got Failed to parse expression 'optional.of([optional.none()])[?0] == optional.of(op
- optionals/optionals/optional_list_optional_of_optindex: expected True, got Failed to parse expression 'optional.of([optional.of(1)])[?0] == optional.of(opt
- optionals/optionals/optional_list_optional_of_index: expected True, got False
- optionals/optionals/map_optional_entry_nested_none: expected True, got Failed to parse expression '{?'a': {'a': optional.none()}.?a}.a == optional.none
- optionals/optionals/list_optional_element_nested_none: expected True, got Failed to parse expression '[?{'a': optional.none()}.?a] == [optional.none()]': 
- optionals/optionals/list_optional_elements_nested: expected True, got Failed to parse expression '[?optional.of(optional.none()), ?optional.none(), ?o
- string/size/one_unicode: expected 1, got 2
- string/size/unicode: expected 5, got 10
- timestamps/timestamp_conversions/toInt_timestamp: expected 1234567890, got RuntimeError: Undefined variable or function: 'int'. Check that the variable is 
- timestamps/timestamp_conversions/toString_timestamp: expected '2009-02-13T23:31:30Z', got '2009-02-13T23:31:30+00:00'
- timestamps/timestamp_conversions/toString_timestamp_nanos: expected '9999-12-31T23:59:59.999999999Z', got '9999-12-31T23:59:59.999999999+00:00'
- timestamps/duration_conversions/toString_duration: expected '1000000s', got '277h46m40s'
- timestamps/duration_conversions/toString_duration_max: expected '315576000000.999999999s', got '2562047h47m17s'
- timestamps/duration_conversions/toString_duration_min: expected '-315576000000.999999999s', got '-2562047h47m16.709551616s'
- timestamps/timestamp_selectors_tz/getDate: expected 14, got RuntimeError: Undefined variable or function: 'getDate'. Check that the variable
- timestamps/timestamp_selectors_tz/getDayOfMonth_name_pos: expected 12, got RuntimeError: Undefined variable or function: 'getDayOfMonth'. Check that the va
- timestamps/timestamp_selectors_tz/getDayOfMonth_numerical_pos: expected 13, got RuntimeError: Undefined variable or function: 'getDayOfMonth'. Check that the va
- timestamps/timestamp_selectors_tz/getDayOfMonth_numerical_neg: expected 11, got RuntimeError: Undefined variable or function: 'getDayOfMonth'. Check that the va
- timestamps/timestamp_selectors_tz/getDayOfMonth_name_neg: expected 11, got RuntimeError: Undefined variable or function: 'getDayOfMonth'. Check that the va
- timestamps/timestamp_selectors_tz/getDayOfWeek: expected 5, got RuntimeError: Undefined variable or function: 'getDayOfWeek'. Check that the var
- timestamps/timestamp_selectors_tz/getDayOfYear: expected 43, got RuntimeError: Undefined variable or function: 'getDayOfYear'. Check that the var
- timestamps/timestamp_selectors_tz/getFullYear: expected 2009, got RuntimeError: Undefined variable or function: 'getFullYear'. Check that the vari
- timestamps/timestamp_selectors_tz/getHours: expected 1, got RuntimeError: Undefined variable or function: 'getHours'. Check that the variabl
- timestamps/timestamp_selectors_tz/getMinutes: expected 16, got RuntimeError: Undefined variable or function: 'getMinutes'. Check that the varia
- timestamps/timestamp_selectors_tz/getMonth: expected 1, got RuntimeError: Undefined variable or function: 'getMonth'. Check that the variabl
- timestamps/timestamp_selectors_tz/getSeconds: expected 30, got RuntimeError: Undefined variable or function: 'getSeconds'. Check that the varia
- timestamps/timestamp_arithmetic/add_time_to_duration: expected True, got TypeError: Unsupported operation: duration + timestamp. CEL does not coerce betw
- timestamps/timestamp_arithmetic/add_max_duration_to_min_time: expected True, got False
- timestamps/timestamp_arithmetic/subtract_max_duration_from_max_time: expected True, got False
- timestamps/duration_range/from_string_under: expected 'an error', got '-9223372036.854774'
- timestamps/duration_range/from_string_over: expected 'an error', got '9223372036.854774'
- timestamps/duration_range/from_string_under_boundary: expected 'an error', got '-9223372036.854774'
- timestamps/duration_range/from_string_over_boundary: expected 'an error', got '9223372036.854774'
- timestamps/duration_range/from_string_nanos_under_boundary: expected 'an error', got '-9223372037.854774'
- timestamps/duration_range/from_string_nanos_over_boundary: expected 'an error', got '9223372037.854774'
- timestamps/duration_range/add_under: expected 'an error', got '-18446744073.709553'
- timestamps/duration_range/add_over: expected 'an error', got '18446744073.709553'
- timestamps/duration_range/add_nanos_under: expected 'an error', got '-9223372037.854774'
- timestamps/duration_range/add_nanos_over: expected 'an error', got '9223372037.854774'
- timestamps/duration_range/sub_under: expected 'an error', got '-18446744073.709553'
- timestamps/duration_range/sub_over: expected 'an error', got '18446744073.709553'
- timestamps/duration_range/sub_nanos_under: expected 'an error', got '-9223372037.854774'
- timestamps/duration_range/sub_nanos_over: expected 'an error', got '9223372037.854774'

</details>

### cel-expr-python 0.1.4

| Item | Result | Evidence |
|---|---|---|
| Conformance | PASS | 1265 / 1271 applicable (154 not applicable) |
| Golden set | PASS | 169 / 169 |
| Optional field selection | PASS | `item.?vip.orValue("standard")` ok, `item.?a.orValue(0.0)` ok, `item.?vip.hasValue()` ok |
| Mixed number overloads registered | PASS | registration API: yes; `item.price * item.qty` ok, `item.qty * 2` ok, `item.price / 2` ok, `item.n % 3` ok, `item.qty > 2` ok, `item.big + 1` ok, `7 / 2` ok |
| Custom macro `default(x, d)` | FAIL | NewEnv(macros=[...]): refused (TypeError); Options(macros=[...]): refused (TypeError); CelExtension with a FunctionDecl 'default' (dyn, dyn) -> dyn: accepted; check failed (CelError: NOT_FOUND: Key not found in map : "vip") |
| Cost limit enforced | FAIL | Options(cost_limit=n): refused (TypeError); Options(comprehension_max_iterations=n): refused (TypeError); NewEnv(cost_limit=n): refused (TypeError) |
| RE2 only | PASS | backreference refused: yes; `^(a+)+$` on 30 a's + '!': 0.04 ms |
| Time on a 10.5 MB item, p50/p99 incl. conversion | FAIL | `item.id` 131.5/145.5 ms; `item.price * item.qty` 125.9/144.3 ms; `Order {{ item.id }} for {{ item.customer.name }}` 125.6/135.1 ms; `item.rows.size()` 127.4/141.1 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` nan/nan ms (INTERNAL: Iteration budget exceeded [INTERNAL]) |
| Same, item converted once (p50/p99) | — | `item.id` 0.01/29.65 ms; `item.price * item.qty` 0.01/26.78 ms; `Order {{ item.id }} for {{ item.customer.name }}` 0.00/26.04 ms; `item.rows.size()` 0.01/26.52 ms; `item.rows.exists(r, r.sku == "SKU-9999999")` nan/nan ms |
| Wall clock bounded by the cost limit alone | FAIL | 12 / 20 adversarial expressions under 100 ms |
| Determinism across 5 processes | FAIL | differs: `item.m.map(k, k)`, `item.m.filter(k, item.m[k] > 2.0)`, `Keys {{ item.m.map(k, k) }}`, `item.m` |
| Licence (licence file) | Apache-2.0 | cel_expr_python-0.1.4.dist-info/licenses/LICENSE: Apache License Version 2.0, January 2004 http://www.apache.org/licenses/ |
| Killable worker (fallback) | — | runaway answered in at most 107 ms at a 100 ms limit; hop p50/p99 0.02/0.08 ms |

Measured on `the build host`, Python 3.12.12, 27.2 s.

<details><summary>Adversarial expressions (ms; status)</summary>

| # | ms | status | expression |
|---|---|---|---|
| 1 | 406.3 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, item.l.map(y, x + y)).size()` |
| 2 | 1.8 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.all(x, item.l.all(y, x + y >= 0.0))` |
| 3 | 1.7 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.exists(x, item.l.exists(y, x == -1.0))` |
| 4 | 1.8 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.filter(x, item.l.exists(y, y == x + 0.5)).size()` |
| 5 | 408.4 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(a, item.l.filter(b, b > a)).size()` |
| 6 | 1.8 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.exists_one(x, item.l.exists(y, y == x * 2.5))` |
| 7 | 1.8 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.m.all(k, item.m.exists(j, j == k))` |
| 8 | 407.1 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, item.l).size()` |
| 9 | 406.4 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, [x, x, x, x]).map(y, y.map(z, z * 2.0)).size()` |
| 10 | 8.0 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.small.map(a, item.small.map(b, item.small.map(c, a + b + c))).size()` |
| 11 | 568.0 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, item.s + item.s).size()` |
| 12 | 426.9 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, item.s.contains(string(x))).size()` |
| 13 | 38.3 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.filter(x, item.s.matches(string(x) + '$')).size()` |
| 14 | 1.6 | value | `item.s.matches('^(a*)*$')` |
| 15 | 1.6 | value | `item.s.matches('(a|aa)+b')` |
| 16 | 1.6 | value | `item.s.matches('^(a+)+$')` |
| 17 | 7.5 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.small.map(a, item.small.map(b, item.small.map(c, item.small.map(d, a)))).size()` |
| 18 | 405.7 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `item.l.map(x, item.l.size() + item.l.map(y, y).size()).size()` |
| 19 | 407.0 | error: INTERNAL: Iteration budget exceeded [INTERNAL] | `size(item.l.map(x, item.l.map(y, string(y))))` |
| 20 | 0.0 | refused at compile: CANCELLED: Expression recursion limit exceeded. limit: 32 [C | `item.l.size() + item.l.size() + item.l.size() + item.l.size(… (3997 chars)` |

</details>

<details><summary>Golden failures</summary>

- none

</details>

<details><summary>Conformance failures</summary>

- conversions/string/double_hard: expected '-0.0045', got '-0.0044999999999999997'
- fields/qualified_identifier_resolution/qualified_identifier_resolution_unchecked: expected 'yeah', got UNKNOWN: No value with name "a" found in Activation
- fields/qualified_identifier_resolution/map_value_repeat_key_heterogeneous: expected 'an error', got 1
- timestamps/timestamp_arithmetic/subtract_max_duration_from_max_time: expected True, got False
- timestamps/timestamp_arithmetic/add_duration_to_duration_max: expected True, got OUT_OF_RANGE: integer overflow
- timestamps/timestamp_arithmetic/subtract_duration_from_duration_min: expected True, got OUT_OF_RANGE: integer overflow

</details>
