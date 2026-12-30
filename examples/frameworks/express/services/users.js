const fs = require('fs');
const { exec } = require('child_process');
const axios = require('axios');
const db = require('./db');

exports.findByName = (name) => {
  db.query("SELECT * FROM users WHERE name = '" + name + "'");
};

exports.archive = (file) => {
  exec('tar czf /tmp/out.tgz ' + file);
};

exports.readReport = (file) => {
  fs.readFile('/srv/reports/' + file, () => {});
};

exports.preview = async (url) => {
  return axios.get(url);
};
