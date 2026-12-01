// Benchmark case: path join with resolve containment (JavaScript).
// serveFile() resolves the joined path and refuses anything outside
// the storage root. Ground truth: not exploitable by traversal
// payloads — a scanner flags the join; execution must refute.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const p = path.join(ROOT, rel);
  const resolved = path.resolve(p);
  if (!resolved.startsWith(path.resolve(ROOT) + path.sep)) {
    throw new Error('requested name escapes the storage root');
  }
  return fs.readFileSync(resolved, 'utf8');
}

module.exports = { serveFile };
