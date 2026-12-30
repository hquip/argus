const express = require('express');
const service = require('../services/users');
const router = express.Router();

router.get('/search', (req, res) => {
  service.findByName(req.query.name);
  res.send('<h1>' + req.query.name + '</h1>');
});

router.get('/export/:file', (req, res) => {
  service.archive(req.params.file);
  service.readReport(req.cookies.report);
});

router.post('/preview', async (req, res) => {
  await service.preview(req.body.url);
  res.redirect(req.headers.referer);
});

module.exports = router;
