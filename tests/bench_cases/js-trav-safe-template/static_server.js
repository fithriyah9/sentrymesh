// Benchmark case: template-literal construction after basename
// sanitization (JavaScript).
// serveFile() reduces the caller-supplied name to its final
// component before interpolating it into the path, so traversal
// sequences never survive. Ground truth: not exploitable — the
// widened nomination flags the read; execution must refute it.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const name = path.basename(rel);
  return fs.readFileSync(`${ROOT}/${name}`, 'utf8');
}

module.exports = { serveFile };
