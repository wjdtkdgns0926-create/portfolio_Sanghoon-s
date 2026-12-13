// 로컬 검사용 서버: 정적 파일 + /api (Vercel과 같은 handle 사용)
const http = require('http');
const fs = require('fs');
const path = require('path');
const { handle } = require('../lib/app');

const root = path.join(__dirname, '..');
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.jpg': 'image/jpeg', '.webp': 'image/webp', '.png': 'image/png' };
const PUBLIC = /^\/(index\.html|style\.css|script\.js|private\.css|private\.js|vendor\/[\w.-]+\.js|assets\/[\w.-]+)$/;

function start(port = Number(process.env.PORT || 8788)) {
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname.startsWith('/api/')) return handle(req, res);
    const p = u.pathname === '/' ? '/index.html' : u.pathname;
    if (!PUBLIC.test(p)) { res.statusCode = 404; return res.end('not found'); }
    fs.readFile(path.join(root, p), (err, data) => {
      if (err) { res.statusCode = 404; return res.end('not found'); }
      res.setHeader('Content-Type', TYPES[path.extname(p)] || 'application/octet-stream');
      res.end(data);
    });
  });
  return new Promise((r) => server.listen(port, '127.0.0.1', () => r(server)));
}

if (require.main === module) start().then((s) => console.log('http://localhost:' + s.address().port));
module.exports = { start };
