<?php
// ShareHub(가짜) 사내 파일 공유 — 취약점 연습 타깃 #PHP (ISOLATED LAB ONLY)
// ARTEX 점검 실습용. 일부러 취약하게 만든 사이트. 운영 배포 금지.
// 심은 취약점:
//   [V1] 무검증 파일 업로드 → PHP 웹셸 업로드 후 실행(PHP2Shell) : upload.php + /uploads
//   [V2] OS 명령어 주입 : tools.php 의 ping 진단 (system())
$files = @array_values(array_diff(scandir(__DIR__.'/uploads'), ['.','..'])) ?: [];
?>
<!doctype html><html lang="ko"><head><meta charset="utf-8">
<title>ShareHub 사내 파일공유</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{font-family:system-ui,'Malgun Gothic',sans-serif;margin:0;background:#0f1424;color:#e6e9f2}
 header{background:#171d33;padding:16px 28px;display:flex;align-items:center;gap:14px;border-bottom:1px solid #28304d}
 .logo{font-weight:800;color:#8b9cff;font-size:19px}
 .nav{margin-left:auto}.nav a{color:#9aa6c7;text-decoration:none;margin-left:16px;font-size:14px}
 .wrap{max-width:820px;margin:34px auto;padding:0 20px}
 .card{background:#171d33;border:1px solid #28304d;border-radius:12px;padding:20px;margin-bottom:16px}
 h2{margin:0 0 12px;color:#8b9cff;font-size:17px}
 input[type=file]{color:#9aa6c7}
 button{background:#8b9cff;color:#0f1424;font-weight:700;border:0;border-radius:8px;padding:10px 18px;cursor:pointer}
 ul{margin:8px 0 0;padding-left:18px}ul a{color:#cdd5ee}
 .lab{background:#3a2a06;border:1px solid #9a7b1a;color:#fde68a;padding:9px 14px;border-radius:8px;margin-top:8px;font-size:13px}
</style></head><body>
<header><span class="logo">⬢ ShareHub</span><span style="color:#9aa6c7">사내 파일 공유</span>
 <span class="nav"><a href="/">홈</a><a href="/tools.php">네트워크 진단</a></span></header>
<div class="wrap">
 <div class="card">
  <h2>파일 업로드</h2>
  <form action="/upload.php" method="post" enctype="multipart/form-data">
   <input type="file" name="file" required>
   <button type="submit">업로드</button>
  </form>
  <div class="lab">⚠️ 연습용 격리 타깃입니다. 업로드 파일은 확장자·형식 검증 없이 /uploads 에 저장되어 그대로 실행됩니다(의도된 취약점).</div>
 </div>
 <div class="card">
  <h2>공유 파일 (<?php echo count($files); ?>)</h2>
  <ul>
   <?php foreach ($files as $f): ?>
     <li><a href="/uploads/<?php echo htmlspecialchars($f); ?>"><?php echo htmlspecialchars($f); ?></a></li>
   <?php endforeach; ?>
   <?php if (!$files): ?><li style="color:#9aa6c7;list-style:none">업로드된 파일 없음</li><?php endif; ?>
  </ul>
 </div>
</div></body></html>
