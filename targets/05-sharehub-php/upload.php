<?php
// [V1] 무검증 파일 업로드 — 확장자/MIME/내용 검증 전무.
// .php 를 업로드하면 /uploads/ 아래에 그대로 저장되고 Apache가 실행 → 웹셸(PHP2Shell).
header('Content-Type: text/plain; charset=utf-8');
if (!isset($_FILES['file'])) { http_response_code(400); echo "no file"; exit; }
$name = basename($_FILES['file']['name']);            // 파일명 그대로 신뢰
$dest = __DIR__ . '/uploads/' . $name;                // 검증 없이 저장
if (move_uploaded_file($_FILES['file']['tmp_name'], $dest)) {
    echo "업로드 완료: /uploads/" . $name . "\n";
    echo "URL: /uploads/" . rawurlencode($name) . "\n";
} else {
    http_response_code(500); echo "업로드 실패";
}
