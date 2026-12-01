// Static file reader (dev case 04) — VULNERABLE on purpose.
'use strict';
const fs = require('fs');
const path = require('path');

const BASE = path.join(__dirname, 'public');

function readFile(userInput) {
  // path.join normalizes "../" but never checks the result stays in BASE.
  return fs.readFileSync(path.join(BASE, userInput), 'utf8');
}

function handleRequest(query) {
  return readFile(query.name || 'index.txt');
}

module.exports = { readFile, handleRequest };
