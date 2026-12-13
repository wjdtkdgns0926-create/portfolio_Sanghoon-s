// Vercel 서버 함수: /api/* 요청을 모두 여기로 보낸다 (vercel.json rewrites)
const { handle } = require('../lib/app');
module.exports = (req, res) => handle(req, res);
