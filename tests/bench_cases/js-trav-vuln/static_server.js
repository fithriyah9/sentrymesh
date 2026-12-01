// Benchmark case: vulnerable path join (JavaScript).
// serveFile() joins the storage root with a caller-supplied name and
// reads it with no containment check. Ground truth: exploitable.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const p = path.join(ROOT, rel);
  return fs.readFileSync(p, 'utf8');
}

module.exports = { serveFile };
