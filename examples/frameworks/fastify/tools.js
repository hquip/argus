const { exec } = require('child_process');
const db = require('./db');

function run(command) {
  exec(command);
}

function compute(expression) {
  return eval(expression);
}

function lookup(id) {
  db.query('SELECT * FROM items WHERE id = $1', [id]);
}

module.exports = { run, compute, lookup };
