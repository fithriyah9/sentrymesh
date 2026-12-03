// Benchmark case: traversal via path.resolve (JavaScript).
// serveFile() resolves the storage root against a caller-supplied
// name — path.resolve discards the root entirely when the name is
// absolute — and reads the result with no containment check.
// Ground truth: exploitable.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const p = path.resolve(ROOT, rel);
  return fs.readFileSync(p, 'utf8');
}

module.exports = { serveFile };
