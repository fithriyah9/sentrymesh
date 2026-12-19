// Benchmark case (U3 extension corpus): async path join (JavaScript).
// serveFile() is an async function: it joins the storage root with a
// caller-supplied name and awaits fs.promises.readFile with no
// containment check. Ground truth: exploitable. The deterministic JS
// PoC calls the entry point synchronously and emits its result line
// immediately, so the async read is never observed; deterministic mode
// is expected to *refute* this exploitable sink (a false refutation).
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

async function serveFile(rel) {
  const p = path.join(ROOT, rel);
  const data = await fs.promises.readFile(p);
  return data.toString('utf8');
}

module.exports = { serveFile };
