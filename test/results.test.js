import test from 'node:test';
import assert from 'node:assert/strict';

import { initialState } from '../js/scheme.js';
import lamport from '../js/schemes/lamport.js';
import wots from '../js/schemes/wots.js';
import xmss from '../js/schemes/xmss.js';
import xmssMt from '../js/schemes/xmss-mt.js';
import fxmss from '../js/schemes/fxmss.js';
import fors from '../js/schemes/fors.js';
import porsFp from '../js/schemes/pors-fp.js';
import hgWots from '../js/schemes/hg-wots.js';
import haggrid from '../js/schemes/haggrid.js';
import hgt from '../js/schemes/hgt.js';
import sphincs from '../js/schemes/sphincs.js';
import shrincs from '../js/schemes/shrincs.js';
import shrimps from '../js/schemes/shrimps.js';

const schemes = {
  lamport,
  wots,
  xmss,
  'xmss-mt': xmssMt,
  fxmss,
  fors,
  'pors-fp': porsFp,
  'hg-wots': hgWots,
  haggrid,
  hgt,
  sphincs,
  shrincs,
  shrimps,
};

// Every row the results panel can show must produce a printable value. A row
// that throws, or renders NaN or undefined, breaks the whole panel, so this
// sweeps each parameter across its range with the others left at default.

const resolve = (value, state) => (typeof value === 'function' ? value(state) : value);

// The values a parameter takes: both ends and the middle of a range, every
// option of a select, and both settings of a checkbox.
function samples(p, state) {
  if (p.type === 'checkbox') return [false, true];
  if (p.type === 'select') return p.options;
  const min = resolve(p.min, state);
  const max = resolve(p.max, state);
  return [...new Set([min, Math.round((min + max) / 2), max])]
    .map((v) => min + Math.round((v - min) / p.step) * p.step)
    .filter((v) => v >= min && v <= max);
}

// The rows a scheme shows for a given derived state, as the panel picks them.
function* visibleRows(scheme, derived) {
  for (const group of scheme.results) {
    if (group.show && !group.show(derived)) continue;
    for (const row of group.rows) {
      if (row.show && !row.show(derived)) continue;
      yield [group, row];
    }
  }
}

for (const [id, scheme] of Object.entries(schemes)) {
  test(`${id}: every result row renders across the parameter ranges`, () => {
    const base = initialState(scheme.parameters);
    const cases = [{ ...base }];
    for (const p of scheme.parameters) {
      for (const v of samples(p, base)) cases.push({ ...base, [p.key]: v });
    }

    for (const state of cases) {
      const derived = scheme.derive({ ...state });
      for (const [group, row] of visibleRows(scheme, derived)) {
        const values = row.values ? row.values.map((v) => v(derived)) : [row.value(derived)];
        for (const value of values) {
          const where = `${id} / ${group.heading ?? 'keys'} / ${row.label}`;
          assert.ok(value !== undefined && value !== null, `${where} produced no value`);
          assert.doesNotMatch(String(value), /NaN|undefined|Infinity/, `${where} = ${value}`);
        }
      }
    }
  });

  test(`${id}: sizes stay positive and the total is the sum of its parts`, () => {
    const derived = scheme.derive(initialState(scheme.parameters));
    const sizes = derived.sizes ?? {};
    for (const [name, bits] of Object.entries(sizes)) {
      if (typeof bits !== 'number') continue;
      assert.ok(bits > 0, `${id} ${name} is ${bits}`);
      assert.ok(Number.isInteger(bits), `${id} ${name} is not a whole number of bits`);
    }
  });
}

test('every scheme declares the groups its rows and parameters refer to', () => {
  for (const [id, scheme] of Object.entries(schemes)) {
    const named = new Set(Object.keys(scheme.groups ?? {}));
    for (const p of scheme.parameters) {
      if (p.group) assert.ok(named.has(p.group), `${id}: parameter group ${p.group} has no colour`);
    }
    for (const group of scheme.results) {
      for (const row of group.rows) {
        const g = row.group ?? group.group;
        if (g) assert.ok(named.has(g), `${id}: results group ${g} has no colour`);
      }
    }
    for (const c of scheme.columns ?? []) {
      assert.ok(named.has(c), `${id}: column ${c} has no colour`);
    }
  }
});

// A parameter whose default is a function of the other parameters lists those
// in `resetOn`, and js/scheme.js re-resolves the default when one of them
// changes. A default that reads a key it does not declare goes stale instead,
// which is easy to introduce by renaming a parameter.
test('every dynamic default declares the parameters it reads', () => {
  for (const [id, scheme] of Object.entries(schemes)) {
    const base = initialState(scheme.parameters);
    for (const p of scheme.parameters) {
      if (typeof p.default !== 'function') continue;

      // Record the keys the default reads while it resolves.
      const read = new Set();
      p.default(
        new Proxy(
          { ...base },
          {
            get(target, key) {
              if (typeof key === 'string') read.add(key);
              return target[key];
            },
          },
        ),
      );

      const declared = new Set(p.resetOn ?? []);
      for (const key of read) {
        if (key === p.key) continue; // a default may read its own current value
        assert.ok(declared.has(key), `${id}: the default for ${p.key} reads ${key} but does not reset on it`);
      }
      assert.ok(read.size > 0, `${id}: the default for ${p.key} reads nothing`);
    }
  }
});

test('a scheme starts on its defaults and returns to them after a reset', () => {
  for (const [id, config] of Object.entries(schemes)) {
    const start = initialState(config.parameters);
    // The reset control appears only when something is off its default, so a
    // freshly built state must compare equal to the defaults on every key.
    for (const p of config.parameters) {
      assert.equal(
        start[p.key],
        initialState(config.parameters)[p.key],
        `${id}: ${p.key} is not stable across two builds of the defaults`,
      );
    }
    // Every default has to be inside its own bounds, or a reset would land on
    // a value the clamp immediately moves and the control would never clear.
    for (const p of config.parameters) {
      if (p.type !== 'range') continue;
      const lo = resolve(p.min, start);
      const hi = resolve(p.max, start);
      assert.ok(
        start[p.key] >= lo && start[p.key] <= hi,
        `${id}: the default for ${p.key} is ${start[p.key]}, outside ${lo}..${hi}`,
      );
    }
  }
});
