<?php
// OL takeoff — intake
// Receives a plan set description, stores it OUTSIDE the web root, and relays a notification.
// No account, no database, no third-party JS. Every request is logged with its IP hash.
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'POST only']);
    exit;
}

$STORE = __DIR__ . '/../../ol-intake/';            // sibling of the web root, never served
$LOG   = $STORE . 'intake.jsonl';
$NOTIFY_URL = getenv('OL_INTAKE_NOTIFY_URL') ?: ''; // ntfy.sh topic; empty = no push, log only

function field(string $k, int $max = 4000): string {
    $v = $_POST[$k] ?? '';
    if (!is_string($v)) return '';
    $v = trim($v);
    return mb_substr($v, 0, $max);
}
function clean(string $s): string {           // strip control chars, keep newlines
    return preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/u', '', $s) ?? '';
}

$email = field('courriel', 320);
$name  = clean(field('nom', 200));
$kind  = clean(field('type', 120));
$when  = clean(field('delai', 80));
$scope = clean(field('mandat', 4000));
$planUrl = clean(field('lien', 500));
$hp    = field('website', 200);               // honeypot

$errors = [];
if ($hp !== '') $errors[] = 'spam';
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'courriel';
if (mb_strlen($scope) < 20) $errors[] = 'mandat';
if (!preg_match('~^https?://~i', $planUrl)) $errors[] = 'lien';

// crude flood guard: one accepted request per IP hash per 60 s
$ipHash = hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . (getenv('OL_INTAKE_SALT') ?: 'ol-salt'));
$recent = file_exists($LOG);
if ($recent) {
    $fh = fopen($LOG, 'r');
    $tailStart = max(0, (int)shell_exec('wc -c < ' . escapeshellarg($LOG)) - 20000);
    fseek($fh, $tailStart);
    $now = time();
    while (($line = fgets($fh)) !== false) {
        $j = json_decode($line, true);
        if (is_array($j) && ($j['ip'] ?? '') === $ipHash && $now - (int)($j['t'] ?? 0) < 60) {
            $errors[] = 'trop_rapide';
            break;
        }
    }
    fclose($fh);
}

if ($errors) {
    http_response_code(422);
    echo json_encode(['ok' => false, 'fields' => array_values(array_unique($errors))]);
    exit;
}

if (!is_dir($STORE)) @mkdir($STORE, 0700, true);
$id = bin2hex(random_bytes(8));
$record = [
    'id' => $id,
    't' => time(),
    'at' => gmdate('c'),
    'ip' => $ipHash,
    'email' => $email,
    'nom' => $name,
    'type' => $kind,
    'delai' => $when,
    'mandat' => $scope,
    'lien' => $planUrl,
    'ua' => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 200),
    'ref' => substr($_SERVER['HTTP_REFERER'] ?? '', 0, 300),
];
$line = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
$fh = fopen($LOG, 'a');
if (!$fh || fwrite($fh, $line) === false) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'store']);
    exit;
}
fflush($fh); fsync($fh); fclose($fh);
chmod($LOG, 0600);

if ($NOTIFY_URL !== '') {
    $payload = "Nouvelle demande de prise de quantités\n"
             . "Type: {$kind}\nDélai: {$when}\nCourriel: {$email}\nNom: {$name}\n"
             . "Lien plans: {$planUrl}\n\nMandat:\n{$scope}\n\nRef: {$id}";
    $ctx = stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Content-Type: text/plain; charset=utf-8\r\nTitle: Demande OL " . urlencode($kind),
        'content' => $payload,
        'timeout' => 10,
    ]]);
    @file_get_contents($NOTIFY_URL, false, $ctx);
}

echo json_encode(['ok' => true, 'ref' => $id,
    'msg' => 'Reçu. Réponse par courriel sous 24 h ouvrables. / Received — reply within 1 business day.']);
