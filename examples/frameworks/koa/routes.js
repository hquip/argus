const Router = require('@koa/router');
const repo = require('./repo');
const router = new Router();

router.get('/items', async (ctx) => {
  await repo.byName(ctx.query.name);
  ctx.body = '<p>' + ctx.query.name + '</p>';
});

router.get('/safe/items', async (ctx) => {
  await repo.byId(ctx.query.id);
});

module.exports = router;
