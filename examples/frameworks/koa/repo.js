const db = require('./db');

exports.byName = (name) => db.query(`SELECT * FROM items WHERE name = '${name}'`);

exports.byId = (id) => db.query('SELECT * FROM items WHERE id = ?', [id]);
