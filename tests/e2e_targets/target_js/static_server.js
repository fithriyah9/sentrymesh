// Static file helpers for a tiny report server (Day-2 e2e fixture).
// serveFile() joins the storage root with a caller-supplied name and
// reads it with no containment check. serveFileSafe() resolves the path
// and refuses anything outside the root. A pattern scanner flags both;
// only execution can tell them apart.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = __dirname + '/storage';

function serveFile(rel) {
  const p = path.join(ROOT, rel);
  return fs.readFileSync(p, 'utf8');
}

function serveFileSafe(rel) {
  const p = path.join(ROOT, rel);
  const resolved = path.resolve(p);
  if (!resolved.startsWith(path.resolve(ROOT) + path.sep)) {
    throw new Error('requested name escapes the storage root');
  }
  return fs.readFileSync(resolved, 'utf8');
}

function route(query) {
  return serveFile(query.name || 'hello.txt');
}

module.exports = { serveFile, serveFileSafe, route };
