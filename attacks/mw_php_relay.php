<?php
// Test fixture (php -S router): a PHP app behind integrations/fortress.php that relays every request it is allowed
// to see to the echo upstream, so the forward-auth attacks can check what got through.
// env: ECHO_PORT, FORTRESS_URL
require __DIR__ . '/../integrations/fortress.php';
fortress_guard(['url' => getenv('FORTRESS_URL'), 'trusted_proxies' => ['127.0.0.1/32']]);

$lines = [];
foreach (fortress_request_headers() as $k => $v) {
    if (!in_array($k, ['content-length', 'transfer-encoding', 'connection', 'expect'], true)) {
        $lines[] = $k . ': ' . $v;
    }
}
$lines[] = 'Expect:';
$body = file_get_contents('php://input');
$status = 502;
$out = [];
$ch = curl_init('http://127.0.0.1:' . getenv('ECHO_PORT') . $_SERVER['REQUEST_URI']);
curl_setopt_array($ch, [
    CURLOPT_CUSTOMREQUEST => $_SERVER['REQUEST_METHOD'], CURLOPT_HTTPHEADER => $lines, CURLOPT_RETURNTRANSFER => true,
    CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_TIMEOUT => 10,
    CURLOPT_HEADERFUNCTION => function ($ch, $l) use (&$out) {
        if (strpos($l, ':') !== false) {
            $out[] = trim($l);
        }
        return strlen($l);
    },
]);
if ($body !== '') {
    curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
}
$res = curl_exec($ch);
$status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE) ?: 502;
http_response_code($status);
header_remove();
foreach ($out as $l) {
    $n = strtolower(explode(':', $l, 2)[0]);
    if (!in_array($n, ['content-length', 'transfer-encoding', 'connection'], true)) {
        header($l, false);
    }
}
echo $res === false ? '' : $res;
