// Benchmark case: path join with realpath containment (JavaScript).
// serveFile() canonicalizes the joined path (resolving symlinks)
// and refuses anything outside the storage root. Ground truth:
// not exploitable.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const realRoot = fs.realpathSync(ROOT);
  const target = fs.realpathSync(path.join(ROOT, rel));
  if (!target.startsWith(realRoot + path.sep)) {
    throw new Error('requested name escapes the storage root');
  }
  return fs.readFileSync(target, 'utf8');
}

module.exports = { serveFile };
