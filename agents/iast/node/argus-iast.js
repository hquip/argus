// Argus IAST middleware for Express (or any (req, res, next) stack).
// For local and staging test environments only. It reports which sinks a
// request reached: location, call stack and parameter *names*, never values.
//
//   const argus = require('./argus-iast'); // before modules that import child_process
//   app.use(express.json());
//   app.use(argus.middleware());
//   argus.observe(db, ['query', 'execute'], 'sql');
//
// Configured by ARGUS_URL, ARGUS_SCAN_ID and optionally ARGUS_SERVICE,
// ARGUS_APP_ROOT (defaults to the working directory) and ARGUS_COOKIE.
'use strict';
const { AsyncLocalStorage } = require('node:async_hooks');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');

const context = new AsyncLocalStorage();
const send = globalThis.fetch;

function record(kind) {
  const state = context.getStore();
  if (!state) return;
  const root = path.resolve(process.env.ARGUS_APP_ROOT || process.cwd()) + path.sep;
  const stack = [];
  for (const text of String(new Error().stack).split('\n').slice(1)) {
    const hit = /at (?:(.+?) \()?(?:file:\/\/)?(.+?):(\d+):\d+\)?$/.exec(text.trim());
    if (!hit || !hit[2].startsWith(root) || hit[2] === __filename || hit[2].includes('node_modules')) continue;
    stack.push({ file: hit[2].slice(root.length).split(path.sep).join('/'), line: Number(hit[3]), fn: hit[1] || '' });
  }
  if (stack.length) state.sinks.set(`${kind} ${stack[0].file}:${stack[0].line}`, { kind, stack: stack.slice(0, 20) });
}

/** Wraps methods of an object, such as a database client, as sinks of `kind`. */
function observe(target, methods, kind) {
  for (const name of methods) {
    const original = target[name];
    if (typeof original !== 'function') continue;
    target[name] = function (...args) {
      record(kind);
      return original.apply(this, args);
    };
    Object.defineProperties(target[name], Object.getOwnPropertyDescriptors(original));
  }
  return target;
}

observe(childProcess, ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync'], 'command');
observe(fs, ['readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'createReadStream', 'createWriteStream'], 'file');
observe(http, ['request', 'get'], 'http');
observe(https, ['request', 'get'], 'http');

function middleware(options = {}) {
  const url = (options.argusUrl || process.env.ARGUS_URL || 'http://127.0.0.1:7878').replace(/\/+$/, '');
  const scan = options.scanId || process.env.ARGUS_SCAN_ID;
  if (!scan) throw new Error('argus-iast: ARGUS_SCAN_ID is not set');
  const service = options.serviceName || process.env.ARGUS_SERVICE || 'node-app';
  const headers = { 'content-type': 'application/json', 'x-argus': '1' };
  if (process.env.ARGUS_COOKIE) headers.cookie = process.env.ARGUS_COOKIE;

  return (req, res, next) => {
    const state = { sinks: new Map() };
    res.once('close', () => {
      if (!state.sinks.size) return;
      const names = new Set(new URL(req.originalUrl || req.url, 'http://local').searchParams.keys());
      for (const source of [req.body, req.params]) {
        if (source && typeof source === 'object' && !Array.isArray(source) && !Buffer.isBuffer(source)) {
          Object.keys(source).forEach((k) => names.add(k));
        }
      }
      // without a route template, identifiers in the path are left out
      const route = req.route ? (req.baseUrl || '') + req.route.path : (req.originalUrl || req.url)
        .split('?')[0].replace(/\/(\d+|[0-9a-fA-F-]{16,}|[\w.~-]{24,})(?=\/|$)/g, '/{id}');
      const events = [...state.sinks.values()].slice(0, 100).map(({ kind, stack }) => ({
        route: String(route),
        method: req.method,
        sink_kind: kind,
        file: stack[0].file,
        line: stack[0].line,
        stack_trace: stack.map((f) => `${f.file}:${f.line} in ${f.fn}`),
        param_names: [...names].slice(0, 50),
        observed_at: new Date().toISOString(),
        service_name: service,
      }));
      // outside the request's context, so that reporting is not itself observed
      context.exit(() => send(`${url}/api/scans/${scan}/iast/events`, { method: 'POST', headers, body: JSON.stringify({ events }) })
        .catch((e) => console.error(`argus-iast: cannot report: ${e.message}`)));
    });
    context.run(state, next);
  };
}

module.exports = { middleware, observe, record };
