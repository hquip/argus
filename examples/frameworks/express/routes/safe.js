const express = require('express');
const escapeHtml = require('escape-html');
const DOMPurify = require('dompurify');
const service = require('../services/safe');
const router = express.Router();

router.get('/search', (req, res) => {
  service.findByName(req.query.name);
  res.send('<h1>' + escapeHtml(req.query.name) + '</h1>');
});

router.post('/comment', (req, res) => {
  res.send(DOMPurify.sanitize(req.body.html));
});

router.get('/report', (req, res) => {
  service.readReport(req.query.file);
});

module.exports = router;
