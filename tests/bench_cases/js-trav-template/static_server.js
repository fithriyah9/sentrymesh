// Benchmark case: traversal via template-literal construction (JavaScript).
// serveFile() interpolates the storage root and a caller-supplied
// name into a template literal passed to fs.readFileSync.
// Ground truth: exploitable.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  return fs.readFileSync(`${ROOT}/${rel}`, 'utf8');
}

module.exports = { serveFile };
