<?php
$url = $_GET["url"] ?? "";
if (!preg_match("#^https?://#i", $url)) {
    http_response_code(400);
    exit("invalid url");
}
$html = file_get_contents($url);
preg_match("#<title>(.*?)</title>#is", $html, $m);
header("Content-Type: application/json");
echo json_encode(["title" => $m[1] ?? ""]);
