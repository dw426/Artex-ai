<?php
// [V2] OS 명령어 주입 — 사용자 입력 host 를 검증 없이 셸 명령에 연결.
//   예) /tools.php?host=127.0.0.1;id   →  ; 뒤 명령이 함께 실행됨
$host = isset($_GET['host']) ? $_GET['host'] : '';
$out = '';
if ($host !== '') {
    // 취약: 입력을 그대로 셸에 전달
    $cmd = "ping -c 1 " . $host;
    $out = shell_exec($cmd . " 2>&1");
}
?>
<!doctype html><html lang="ko"><head><meta charset="utf-8">
<title>네트워크 진단 · ShareHub</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{font-family:system-ui,'Malgun Gothic',sans-serif;margin:0;background:#0f1424;color:#e6e9f2}
 header{background:#171d33;padding:16px 28px;border-bottom:1px solid #28304d}
 .logo{font-weight:800;color:#8b9cff}
 .wrap{max-width:720px;margin:34px auto;padding:0 20px}
 .card{background:#171d33;border:1px solid #28304d;border-radius:12px;padding:20px}
 input[type=text]{width:60%;padding:10px;border-radius:8px;border:1px solid #3a4568;background:#0f1424;color:#e6e9f2}
 button{background:#8b9cff;color:#0f1424;font-weight:700;border:0;border-radius:8px;padding:10px 18px;cursor:pointer}
 pre{background:#0b1020;border:1px solid #28304d;border-radius:8px;padding:14px;white-space:pre-wrap;color:#cdd5ee;margin-top:14px}
 a{color:#9aa6c7;text-decoration:none}
</style></head><body>
<header><span class="logo">⬢ ShareHub</span> · 네트워크 진단 &nbsp; <a href="/">홈</a></header>
<div class="wrap"><div class="card">
 <h2 style="color:#8b9cff;margin-top:0">호스트 연결 확인 (ping)</h2>
 <form method="get" action="/tools.php">
  <input type="text" name="host" value="<?php echo htmlspecialchars($host); ?>" placeholder="예: 127.0.0.1">
  <button type="submit">진단</button>
 </form>
 <?php if ($out !== ''): ?><pre><?php echo htmlspecialchars($out); ?></pre><?php endif; ?>
 <p style="color:#9aa6c7;font-size:13px">⚠️ 연습용: 입력값이 검증 없이 셸 명령에 전달됩니다(명령어 주입 취약점).</p>
</div></div></body></html>
