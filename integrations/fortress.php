<?php
/**
 * Fortress as drop-in middleware for PHP (plain PHP, WordPress, Laravel, Symfony...). Needs the curl extension.
 * Copy this one file and call it FIRST in your front controller (index.php), before anything reads the request:
 *
 *   require __DIR__ . '/fortress.php';
 *   fortress_guard(['url' => 'http://127.0.0.1:8000']);
 *
 * Run Fortress next to your app with FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 (it never needs a public port).
 * Every request is described to Fortress (/.fortress/auth) before your code runs, like nginx's auth_request:
 *   allowed       -> returns; $_SERVER['HTTP_X_FORTRESS_VERIFIED'] / _CRAWLER / _AUTH are Fortress's (never the
 *                    client's copies) and REMOTE_ADDR / HTTP_X_FORWARDED_FOR / HTTP_X_REAL_IP are the real client
 *   no session    -> the "Checking your browser" page, then exit       refused -> 403 / 429 / ..., then exit
 *   Fortress down -> 503 (fail closed), then exit
 * /.fortress/* is passed to Fortress; /.fortress/auth is never reachable from outside.
 * With PHP-FPM, send every request to this front controller (nginx: try_files ... /index.php?$args), including
 * /.fortress/*, so nothing is served around it.
 *
 * Options: url, trusted_proxies (CIDRs of your own load balancer/CDN), max_body (bytes, default 10 MiB),
 *          timeout (seconds, default 5).
 */

const FORTRESS_SEC = '/.fortress/';
const FORTRESS_AUTH = '/.fortress/auth';
const FORTRESS_SEC_BODY_MAX = 65536;
const FORTRESS_RESP_MAX = 2097152;
const FORTRESS_RESP_MAX_HEADERS = 100;   // a Fortress answer has a handful; more is a broken answer

function fortress_addr($a)
{
    $a = trim((string)$a, " \t[]");
    if (stripos($a, '::ffff:') === 0 && filter_var(substr($a, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $a = substr($a, 7);
    }
    return filter_var($a, FILTER_VALIDATE_IP) ? $a : null;
}

function fortress_in_cidr($ip, $cidr)
{
    $parts = explode('/', trim($cidr), 2);
    $net = fortress_addr($parts[0]);
    if ($net === null) {
        throw new InvalidArgumentException('fortress: bad trusted_proxies entry ' . $cidr);
    }
    $a = inet_pton($ip);
    $n = inet_pton($net);
    if (strlen($a) !== strlen($n)) {
        return false;
    }
    $bits = isset($parts[1]) ? (int)$parts[1] : strlen($n) * 8;
    $bytes = intdiv($bits, 8);
    if (substr($a, 0, $bytes) !== substr($n, 0, $bytes)) {
        return false;
    }
    $rest = $bits % 8;
    if ($rest === 0) {
        return true;
    }
    $mask = (0xff << (8 - $rest)) & 0xff;
    return (ord($a[$bytes]) & $mask) === (ord($n[$bytes]) & $mask);
}

function fortress_trusted($ip, array $cidrs)
{
    foreach ($cidrs as $c) {
        if (fortress_in_cidr($ip, $c)) {
            return true;
        }
    }
    return false;
}

/** The visitor's address: the peer, or the right-most X-Forwarded-For hop your trusted proxies didn't add. */
function fortress_client_ip($peer, $xff, array $trusted)
{
    $p = fortress_addr($peer);
    if ($p === null) {
        return '127.0.0.1';
    }
    if (!fortress_trusted($p, $trusted)) {
        return $p;
    }
    $ip = $p;
    $hops = array_reverse(array_filter(array_map('trim', explode(',', (string)$xff)), 'strlen'));
    foreach ($hops as $h) {
        $a = fortress_addr($h);
        if ($a === null) {
            break;
        }
        $ip = $a;
        if (!fortress_trusted($a, $trusted)) {
            break;
        }
    }
    return $ip;
}

/** The request's headers, lower-case name => value, from $_SERVER (works under every SAPI). */
function fortress_request_headers()
{
    $out = [];
    foreach ($_SERVER as $k => $v) {
        if (strncmp($k, 'HTTP_', 5) === 0) {
            $out[strtolower(str_replace('_', '-', substr($k, 5)))] = (string)$v;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE']) && $_SERVER['CONTENT_TYPE'] !== '') {
        $out['content-type'] = (string)$_SERVER['CONTENT_TYPE'];
    }
    if (isset($_SERVER['CONTENT_LENGTH']) && $_SERVER['CONTENT_LENGTH'] !== '') {
        $out['content-length'] = (string)$_SERVER['CONTENT_LENGTH'];
    }
    return $out;
}

function fortress_route($uri)
{
    $raw = explode('?', $uri, 2)[0];
    $p = rawurldecode($raw);
    $lp = strtolower($p);
    if ($lp === FORTRESS_AUTH || strpos($lp, FORTRESS_AUTH . '/') === 0) {
        return 'hidden';
    }
    return strpos($p, FORTRESS_SEC) === 0 ? 'fortress' : null;
}

/** One request to Fortress: [status, headers (lower-case name => [values]), body], or null if it can't be asked. */
function fortress_ask($base, $method, $path, array $headers, $body, $timeout)
{
    $lines = [];
    foreach ($headers as $k => $v) {
        $lines[] = $k . ': ' . $v;
    }
    $lines[] = 'Expect:';
    $resp = ['h' => [], 'n' => 0];
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $lines,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => $timeout,
        CURLOPT_PROXY => '',
        CURLOPT_NOPROXY => '*',
        CURLOPT_ENCODING => null,
        CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$resp) {
            $i = strpos($line, ':');
            if ($i !== false) {
                if (++$resp['n'] > FORTRESS_RESP_MAX_HEADERS) {
                    return -1;                      // curl then fails the transfer: a broken answer
                }
                $resp['h'][strtolower(trim(substr($line, 0, $i)))][] = trim(substr($line, $i + 1));
            }
            return strlen($line);
        },
    ]);
    if ($body !== null && $body !== '') {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }
    $out = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    if ($out === false || $status < 100 || strlen($out) > FORTRESS_RESP_MAX) {
        return null;
    }
    return [$status, $resp['h'], $out];
}

function fortress_reply($status, array $headers, $body)
{
    $drop = ['connection', 'keep-alive', 'transfer-encoding', 'content-length', 'trailer', 'upgrade'];
    http_response_code($status);
    header_remove();
    foreach ($headers as $k => $values) {
        if (in_array($k, $drop, true)) {
            continue;
        }
        foreach ((array)$values as $i => $v) {
            header($k . ': ' . $v, $i === 0 && $k !== 'set-cookie');
        }
    }
    header('content-length: ' . strlen($body));
    echo $body;
    exit;
}

function fortress_text($status, $msg, array $extra = [])
{
    fortress_reply($status, ['content-type' => ['text/plain; charset=utf-8'], 'cache-control' => ['no-store']] + $extra,
        $msg);
}

/** Reads the body (it stays readable for your app: php://input can be read again) and refuses it if too large. */
function fortress_body($max)
{
    $in = fopen('php://input', 'rb');
    $body = $in ? stream_get_contents($in, $max + 1) : '';
    if ($in) {
        fclose($in);
    }
    if ($body !== false && strlen($body) > $max) {
        fortress_text(413, "Request too large.\n", ['connection' => ['close']]);
    }
    return (string)$body;
}

function fortress_guard(array $opts = [])
{
    $base = rtrim($opts['url'] ?? 'http://127.0.0.1:8000', '/');
    if (!preg_match('#^https?://[^/@]+$#', $base)) {
        throw new InvalidArgumentException('fortress: url must be http(s)://host:port');
    }
    $trusted = $opts['trusted_proxies'] ?? [];
    $max = (int)($opts['max_body'] ?? 10485760);
    $timeout = (int)($opts['timeout'] ?? 5);
    if (!function_exists('curl_init')) {
        fortress_text(503, "Service unavailable.\n", ['retry-after' => ['5']]);
    }

    $h = fortress_request_headers();
    $ip = fortress_client_ip($_SERVER['REMOTE_ADDR'] ?? '', $h['x-forwarded-for'] ?? '', $trusted);
    $uri = (string)($_SERVER['REQUEST_URI'] ?? '/');
    $method = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');
    $host = $h['host'] ?? '';
    $where = fortress_route($uri);
    if ($where === 'hidden') {
        fortress_text(404, "Not found.\n");
    }
    $cl = $h['content-length'] ?? null;
    $limit = $where ? FORTRESS_SEC_BODY_MAX : $max;
    if ($cl !== null && (!ctype_digit($cl) || strlen($cl) > 18 || (int)$cl > $limit)) {
        fortress_text(413, "Request too large.\n", ['connection' => ['close']]);
    }

    $skip = ['x-original-uri', 'x-original-url', 'x-original-method', 'x-forwarded-uri', 'x-forwarded-method',
        'x-forwarded-host', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-port', 'x-forwarded-prefix',
        'x-real-ip', 'forwarded', 'host', 'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer',
        'transfer-encoding', 'content-length', 'expect', 'http2-settings', 'proxy-authorization', 'upgrade'];
    $pass = [];
    foreach ($h as $k => $v) {
        if (!in_array($k, $skip, true) && !preg_match('/[\r\n\0]/', $v)) {
            $pass[$k] = $v;
        }
    }
    $pass['host'] = $host;
    $pass['x-forwarded-for'] = $ip;

    if ($where === 'fortress') {
        $body = fortress_body(FORTRESS_SEC_BODY_MAX);
        $a = fortress_ask($base, $method, $uri, $pass, $body, $timeout);
        if ($a === null) {
            fortress_text(503, "Service unavailable.\n", ['retry-after' => ['5']]);
        }
        fortress_reply($a[0], $a[1], $a[2]);
    }

    $v = fortress_ask($base, 'GET', FORTRESS_AUTH, $pass + ['x-original-uri' => $uri, 'x-original-method' => $method],
        null, $timeout);
    if ($v === null) {
        fortress_text(503, "Service unavailable.\n", ['retry-after' => ['5']]);
    }
    if ($v[0] === 401) {                     // no session yet: the check page, as nginx's error_page does
        $p = fortress_ask($base, 'GET', FORTRESS_SEC . 'page', $pass, null, $timeout);
        if ($p === null) {
            fortress_text(503, "Service unavailable.\n", ['retry-after' => ['5']]);
        }
        fortress_reply($p[0], $p[1], $p[2]);
    }
    if ($v[0] < 200 || $v[0] > 299) {
        $real = (int)($v[1]['x-fortress-status'][0] ?? $v[0]);
        if ($real < 400 || $real > 599 || $real === 401) {
            $real = 403;
        }
        $extra = [];
        $ra = $v[1]['retry-after'][0] ?? '';
        if (ctype_digit($ra)) {
            $extra['retry-after'] = [$ra];
        }
        fortress_text($real, $real === 403 ? "Access denied.\n" : "Refused ($real).\n", $extra);
    }

    // Allowed. Bodies without a length (chunked) are counted here, before your app reads them.
    if ($cl === null && $method !== 'GET' && $method !== 'HEAD') {
        fortress_body($max);
    }
    foreach (['X_FORTRESS_VERIFIED', 'X_FORTRESS_CRAWLER', 'X_FORTRESS_AUTH', 'X_ORIGINAL_URL', 'X_ORIGINAL_URI',
                 'X_ORIGINAL_METHOD', 'X_REWRITE_URL', 'X_HTTP_METHOD_OVERRIDE', 'X_HTTP_METHOD',
                 'X_METHOD_OVERRIDE', 'FORWARDED', 'TRUE_CLIENT_IP', 'X_CLIENT_IP'] as $n) {
        unset($_SERVER['HTTP_' . $n]);
    }
    $_SERVER['REMOTE_ADDR'] = $ip;
    $_SERVER['HTTP_X_FORWARDED_FOR'] = $ip;
    $_SERVER['HTTP_X_REAL_IP'] = $ip;
    foreach (['x-fortress-verified', 'x-fortress-crawler', 'x-fortress-auth'] as $k) {
        if (isset($v[1][$k][0])) {
            $_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v[1][$k][0];
        }
    }
}
