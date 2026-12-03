// Benchmark case: traversal via string concatenation (JavaScript).
// serveFile() builds the path by concatenating the storage root
// with a caller-supplied name and reads it with no containment
// check. Ground truth: exploitable.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  return fs.readFileSync(ROOT + '/' + rel, 'utf8');
}

module.exports = { serveFile };
