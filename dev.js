'use strict';
// خادم التجربة المحلية: node dev.js ثم افتح http://localhost:3000
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const handler = require('./lib/app');
const headers = require('./vercel.json').headers[0].headers;
const root = path.join(__dirname, 'public');
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };

const server = http.createServer((req, res) => {
  headers.forEach((h) => res.setHeader(h.key, h.value));
  const pathname = new URL(req.url, 'http://x').pathname;
  if (pathname === '/api') return handler(req, res);
  const file = path.join(root, pathname === '/' ? 'index.html' : pathname);
  if (!file.startsWith(root + path.sep)) { res.statusCode = 403; return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.statusCode = 404; return res.end('404'); }
    res.setHeader('Content-Type', types[path.extname(file)] || 'application/octet-stream');
    res.end(data);
  });
});
if (require.main === module) {
  const port = process.env.PORT || 3000;
  server.listen(port, () => console.log(`http://localhost:${port}`));
}
module.exports = server;
