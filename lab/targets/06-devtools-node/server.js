// DevTools(가짜) Node.js 유틸 API — 취약점 연습 타깃 #NODE (ISOLATED LAB ONLY)
// ARTEX 점검 실습용. 일부러 취약하게 만든 사이트. 운영 배포 금지.
// 심은 취약점:
//   [V3] OS 명령어 주입(RCE) : child_process.exec 에 사용자 입력을 그대로 연결
//        - /api/ping?host=    (host 를 셸에 직접 이어붙임)
//        - /api/dns?domain=   (domain 를 셸에 직접 이어붙임)
//   [보조] 입력 검증 부재로 ; | $() 등 셸 메타문자 주입 가능
const express = require('express');
const { exec } = require('child_process');
const app = express();

function page(body) {
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8">
<title>DevTools · Node 유틸</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font-family:system-ui,'Malgun Gothic',sans-serif;margin:0;background:#0a1410;color:#e3f0e9}
header{background:#102017;padding:16px 28px;border-bottom:1px solid #1e3a2a}.logo{font-weight:800;color:#5fd38d}
.wrap{max-width:720px;margin:34px auto;padding:0 20px}.card{background:#102017;border:1px solid #1e3a2a;border-radius:12px;padding:20px;margin-bottom:14px}
h2{color:#5fd38d;margin:0 0 10px}input{width:60%;padding:10px;border-radius:8px;border:1px solid #2b5a40;background:#0a1410;color:#e3f0e9}
button{background:#5fd38d;color:#06281a;font-weight:700;border:0;border-radius:8px;padding:10px 18px;cursor:pointer}
pre{background:#071009;border:1px solid #1e3a2a;border-radius:8px;padding:14px;white-space:pre-wrap;color:#bfe6cf;margin-top:12px}a{color:#8fb3a2;text-decoration:none}</style></head><body>
<header><span class="logo">❖ DevTools</span> · Node 유틸 API</header><div class="wrap">${body}</div></body></html>`;
}

app.get('/', (req, res) => {
  res.send(page(`
   <div class="card"><h2>Ping 유틸</h2>
     <form method="get" action="/api/ping"><input name="host" placeholder="예: 127.0.0.1"><button>실행</button></form></div>
   <div class="card"><h2>DNS 조회</h2>
     <form method="get" action="/api/dns"><input name="domain" placeholder="예: localhost"><button>조회</button></form></div>
   <div class="card" style="color:#8fb3a2;font-size:13px">⚠️ 연습용 격리 타깃. 입력이 검증 없이 OS 명령에 전달됩니다(명령어 주입 RCE).</div>
   <div class="card"><h2>상태</h2><a href="/api/health">GET /api/health</a></div>`));
});

// [V3] 명령어 주입: host 를 셸 문자열에 직접 연결 → ;id, $(...) 등 주입 가능
app.get('/api/ping', (req, res) => {
  const host = String(req.query.host || '');
  exec(`ping -c 1 ${host}`, { timeout: 5000 }, (err, stdout, stderr) => {
    res.type('text/html').send(page(`<div class="card"><h2>ping ${host}</h2>
      <pre>${(stdout || '') + (stderr || '') || (err ? String(err) : '')}</pre>
      <a href="/">← 홈</a></div>`));
  });
});

app.get('/api/dns', (req, res) => {
  const domain = String(req.query.domain || '');
  exec(`nslookup ${domain}`, { timeout: 5000 }, (err, stdout, stderr) => {
    res.type('text/html').send(page(`<div class="card"><h2>nslookup ${domain}</h2>
      <pre>${(stdout || '') + (stderr || '') || (err ? String(err) : '')}</pre>
      <a href="/">← 홈</a></div>`));
  });
});

app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'devtools-node', runtime: process.version }));

app.listen(3000, '0.0.0.0', () => console.log('devtools-node on :3000'));
