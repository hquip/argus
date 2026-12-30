const fastify = require('fastify')();
const tools = require('./tools');

fastify.get('/run', async (request, reply) => {
  tools.run(request.query.cmd);
  tools.compute(request.body.expr);
});

fastify.get('/safe', async (request, reply) => {
  tools.lookup(request.params.id);
});
