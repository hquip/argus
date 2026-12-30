const fs = require('fs');
const path = require('path');
const db = require('./db');

const BASE = '/srv/reports/';

exports.findByName = (name) => {
  db.query('SELECT * FROM users WHERE name = ?', [name]);
};

exports.readReport = (file) => {
  const target = path.resolve(BASE, file);
  if (!target.startsWith(BASE)) {
    return;
  }
  fs.readFile(target, () => {});
};
