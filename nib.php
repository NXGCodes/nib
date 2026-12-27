<?php
/* Nib is free software provided as is, without warranty. You use it at your own risk and
 * are responsible for how you use it. Licence: GPL-3.0. See LICENSE and DISCLAIMER.md. */
/**
 * Nib 2.0 by NXG Codes (https://nxgcodes.com). Formerly Server Editor.
 * A file manager and code editor in one PHP file. Upload it, set a password below, use it, delete it.
 * Licence: see the LICENSE file in https://github.com/NXGCodes/nib
 * Icons: Lucide (ISC).
 */

/* ---- Settings ---------------------------------------------------------- */

// Required. At least 10 characters, or a hash made with:  php -r "echo password_hash('your password', PASSWORD_DEFAULT);"
const PASSWORD = '';
// Folder the editor may work in. Empty means the folder this file is in.
const ROOT = '';
// Only these IP addresses may connect. Empty means any.
const ALLOWED_IPS = [];
// Largest file that opens in the editor.
const MAX_EDIT_BYTES = 2097152;
// Sign out after this long without activity.
const IDLE_MINUTES = 30;

/* ---- Bootstrap --------------------------------------------------------- */

const VERSION = '2.0.0';
const MAX_TRIES = 5;
const LOCK_SECONDS = 300;

error_reporting(E_ALL);
ini_set('display_errors', '0');
$nonce = base64_encode(random_bytes(16));
header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');

if (ALLOWED_IPS && !in_array($_SERVER['REMOTE_ADDR'] ?? '', ALLOWED_IPS, true)) {
    http_response_code(403);
    exit('Access denied.');
}

$self = (string) ($_SERVER['SCRIPT_NAME'] ?? '/nib.php');
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
$info = password_get_info(PASSWORD);
$hashed = !empty($info['algo']);
$ready = $hashed || strlen(PASSWORD) >= 10;

ini_set('session.use_strict_mode', '1');
session_name('nib');
session_set_cookie_params(['lifetime' => 0, 'path' => $self, 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
session_start();
if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

$fingerprint = hash('sha256', PASSWORD . '|' . __FILE__);
$signedIn = $ready
    && hash_equals($fingerprint, (string) ($_SESSION['auth'] ?? ''))
    && time() - (int) ($_SESSION['seen'] ?? 0) < IDLE_MINUTES * 60;
if ($signedIn) {
    $_SESSION['seen'] = time();
}

function e($s)
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function csrf_ok()
{
    $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf'] ?? '');
    return is_string($sent) && hash_equals($_SESSION['csrf'], $sent);
}

function password_ok($given)
{
    global $hashed;
    return is_string($given) && ($hashed ? password_verify($given, PASSWORD) : hash_equals(PASSWORD, $given));
}

/* Failed sign-ins are counted per IP on the server, so clearing cookies does not reset them. */
function attempts($change = null)
{
    $file = sys_get_temp_dir() . '/nib_' . sha1(__FILE__) . '.json';
    $h = @fopen($file, 'c+');
    if (!$h) {
        return [0, 0];
    }
    flock($h, LOCK_EX);
    $all = json_decode((string) stream_get_contents($h), true) ?: [];
    $ip = $_SERVER['REMOTE_ADDR'] ?? '?';
    $row = $all[$ip] ?? [0, 0];
    if ($row[1] && $row[1] <= time()) {
        $row = [0, 0];
    }
    if ($change === 'fail') {
        $row[0]++;
        if ($row[0] >= MAX_TRIES) {
            $row[1] = time() + LOCK_SECONDS;
        }
        $all[$ip] = $row;
    } elseif ($change === 'clear') {
        unset($all[$ip]);
    }
    if ($change !== null) {
        ftruncate($h, 0);
        rewind($h);
        fwrite($h, json_encode($all));
    }
    flock($h, LOCK_UN);
    fclose($h);
    return $row;
}

/* ---- Sign in and out --------------------------------------------------- */

$error = '';
$action = $_POST['do'] ?? '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'login' && $ready) {
    if (!csrf_ok()) {
        $error = 'That page had expired. Try again.';
    } elseif (attempts()[1] > time()) {
        $error = 'Too many tries. Wait a few minutes.';
    } elseif (password_ok($_POST['password'] ?? null)) {
        attempts('clear');
        session_regenerate_id(true);
        $_SESSION = ['auth' => $fingerprint, 'seen' => time(), 'csrf' => bin2hex(random_bytes(32))];
        header('Location: ' . $self);
        exit;
    } else {
        usleep(400000);
        $row = attempts('fail');
        $error = $row[1] > time() ? 'Too many tries. Wait a few minutes.' : 'Wrong password. ' . (MAX_TRIES - $row[0]) . ' tries left.';
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'logout' && csrf_ok()) {
    $_SESSION = [];
    session_destroy();
    header('Location: ' . $self);
    exit;
}

/* ---- Files ------------------------------------------------------------- */

class Refused extends Exception
{
}

function root_dir()
{
    static $root = null;
    if ($root === null) {
        $real = realpath(ROOT !== '' ? ROOT : __DIR__);
        if ($real === false) {
            throw new Refused('The ROOT folder does not exist.', 500);
        }
        $root = rtrim(str_replace('\\', '/', $real), '/');
    }
    return $root;
}

function inside($path)
{
    $root = root_dir();
    return $path === $root || strncmp($path, $root . '/', strlen($root) + 1) === 0;
}

function segments($rel)
{
    if (!is_string($rel) || strpos($rel, "\0") !== false) {
        throw new Refused('Invalid path.', 400);
    }
    $out = [];
    foreach (explode('/', $rel) as $part) {
        if ($part === '..' || $part === '.') {
            throw new Refused('Invalid path.', 400);
        }
        if ($part !== '') {
            $out[] = $part;
        }
    }
    return $out;
}

/* A path that exists, with links followed. It must still be inside the root. */
function existing($rel)
{
    $real = realpath(root_dir() . '/' . implode('/', segments($rel)));
    if ($real === false) {
        throw new Refused('Not found.', 404);
    }
    $real = rtrim(str_replace('\\', '/', $real), '/');
    if (!inside($real)) {
        throw new Refused('That is outside the allowed folder.', 403);
    }
    return $real === '' ? '/' : $real;
}

/* The entry itself (a link stays a link), for rename and delete. */
function entry($rel)
{
    $parts = segments($rel);
    if (!$parts) {
        throw new Refused('The top folder cannot be changed.', 400);
    }
    $name = array_pop($parts);
    $path = rtrim(existing(implode('/', $parts)), '/') . '/' . $name;
    if (!file_exists($path) && !is_link($path)) {
        throw new Refused('Not found.', 404);
    }
    return $path;
}

function fresh($dirRel, $name)
{
    if (!is_string($name) || $name === '' || $name === '.' || $name === '..' || strpbrk($name, "/\\\0") !== false) {
        throw new Refused('Use a plain name, without slashes.', 400);
    }
    $dir = existing($dirRel);
    if (!is_dir($dir)) {
        throw new Refused('Not a folder.', 400);
    }
    return rtrim($dir, '/') . '/' . $name;
}

/* The editor will not overwrite, move or delete itself (or a folder holding it). */
function guard_self($path)
{
    $me = str_replace('\\', '/', __FILE__);
    $real = str_replace('\\', '/', (string) realpath($path));
    if ($real !== '' && ($real === $me || strncmp($me, rtrim($real, '/') . '/', strlen(rtrim($real, '/')) + 1) === 0)) {
        throw new Refused('That would affect the editor itself. Use "Remove editor" instead.', 400);
    }
}

function must($ok, $message)
{
    if (!$ok) {
        throw new Refused($message . ' Check permissions.', 500);
    }
}

function remove_tree($path)
{
    if (is_link($path) || !is_dir($path)) {
        must(@unlink($path), 'Could not delete ' . basename($path) . '.');
        return;
    }
    $names = @scandir($path);
    must($names !== false, 'Could not read ' . basename($path) . '.');
    foreach (array_diff($names, ['.', '..']) as $name) {
        remove_tree($path . '/' . $name);
    }
    must(@rmdir($path), 'Could not delete ' . basename($path) . '.');
}

function api($name)
{
    $post = $_SERVER['REQUEST_METHOD'] === 'POST';
    if (!in_array($name, ['list', 'read', 'download'], true) && (!$post || !csrf_ok())) {
        throw new Refused('Your session expired. Reload the page.', 403);
    }
    $in = $post ? $_POST : $_GET;
    $path = $in['path'] ?? '';

    switch ($name) {
        case 'list':
            $dir = existing($path);
            if (!is_dir($dir)) {
                throw new Refused('Not a folder.', 400);
            }
            $names = @scandir($dir);
            must($names !== false, 'Could not open this folder.');
            $items = [];
            foreach (array_diff($names, ['.', '..']) as $n) {
                $full = rtrim($dir, '/') . '/' . $n;
                $link = is_link($full);
                $real = $link ? realpath($full) : $full;
                $blocked = $link && ($real === false || !inside(str_replace('\\', '/', $real)));
                $stat = @lstat($full);
                $isDir = !$blocked && is_dir($full);
                $items[] = [
                    'name' => $n,
                    'dir' => $isDir,
                    'link' => $link,
                    'blocked' => $blocked,
                    'me' => str_replace('\\', '/', (string) $real) === str_replace('\\', '/', __FILE__),
                    'size' => $isDir || !$stat ? null : ($blocked ? null : @filesize($full)),
                    'mtime' => $stat ? $stat['mtime'] : null,
                    'mode' => $stat ? substr(sprintf('%o', $blocked ? $stat['mode'] : @fileperms($full)), -3) : '',
                ];
            }
            usort($items, function ($a, $b) {
                return $a['dir'] === $b['dir'] ? strnatcasecmp($a['name'], $b['name']) : ($a['dir'] ? -1 : 1);
            });
            return ['items' => $items];

        case 'read':
            $file = existing($path);
            if (!is_file($file)) {
                throw new Refused('Not a file.', 400);
            }
            if (filesize($file) > MAX_EDIT_BYTES) {
                throw new Refused('Too large to edit here. Download it instead.', 413);
            }
            $raw = @file_get_contents($file);
            must($raw !== false, 'Could not read the file.');
            if (strpos($raw, "\0") !== false || preg_match('//u', $raw) !== 1) {
                throw new Refused('This is not a UTF-8 text file. Download it instead.', 415);
            }
            return ['content' => $raw, 'version' => sha1($raw), 'crlf' => strpos($raw, "\r\n") !== false, 'writable' => is_writable($file)];

        case 'save':
            $file = existing($path);
            guard_self($file);
            if (!is_file($file) || !isset($_POST['content']) || !is_string($_POST['content'])) {
                throw new Refused('Nothing was saved. The file may be larger than the server accepts.', 400);
            }
            if (empty($_POST['force']) && sha1((string) file_get_contents($file)) !== ($_POST['version'] ?? '')) {
                throw new Refused('The file changed on the server after you opened it.', 409);
            }
            $text = str_replace("\r\n", "\n", $_POST['content']);
            if (!empty($_POST['crlf'])) {
                $text = str_replace("\n", "\r\n", $text);
            }
            must(@file_put_contents($file, $text, LOCK_EX) === strlen($text), 'Could not save the file.');
            return ['version' => sha1($text)];

        case 'mkdir':
        case 'mkfile':
            $new = fresh($path, $in['name'] ?? '');
            if (file_exists($new) || is_link($new)) {
                throw new Refused('That name is already used.', 409);
            }
            must($name === 'mkdir' ? @mkdir($new, 0755) : @file_put_contents($new, '') !== false, 'Could not create it.');
            return [];

        case 'rename':
            $from = entry($path);
            guard_self($from);
            $parts = segments($path);
            array_pop($parts);
            $to = fresh(implode('/', $parts), $in['name'] ?? '');
            if (file_exists($to) || is_link($to)) {
                throw new Refused('That name is already used.', 409);
            }
            must(@rename($from, $to), 'Could not rename it.');
            return [];

        case 'chmod':
            $target = existing($path);
            guard_self($target);
            $mode = $in['mode'] ?? '';
            if (!segments($path) || !is_string($mode) || !preg_match('/^[0-7]{3}$/', $mode)) {
                throw new Refused('Enter three digits from 0 to 7, such as 644.', 400);
            }
            must(@chmod($target, octdec($mode)), 'Could not change permissions.');
            return [];

        case 'delete':
            $target = entry($path);
            if (!is_link($target)) {
                guard_self($target);
            }
            remove_tree($target);
            return [];

        case 'upload':
            $f = $_FILES['file'] ?? null;
            if (!$f || !is_string($f['name']) || $f['error'] !== UPLOAD_ERR_OK) {
                throw new Refused('Upload failed. The file may be larger than the server accepts (' . ini_get('upload_max_filesize') . ').', 400);
            }
            $to = fresh($path, basename($f['name']));
            if (is_link($to) || is_dir($to)) {
                throw new Refused('A folder or link already has that name.', 409);
            }
            if (file_exists($to)) {
                guard_self($to);
                if (empty($_POST['force'])) {
                    throw new Refused('A file with that name already exists.', 409);
                }
            }
            must(@move_uploaded_file($f['tmp_name'], $to), 'Could not store the file.');
            return [];

        case 'download':
            $file = existing($path);
            if (!is_file($file) || !is_readable($file)) {
                throw new Refused('Not a readable file.', 400);
            }
            header('Content-Type: application/octet-stream');
            header("Content-Disposition: attachment; filename*=UTF-8''" . rawurlencode(basename($file)));
            header('Content-Length: ' . filesize($file));
            while (ob_get_level()) {
                ob_end_clean();
            }
            readfile($file);
            exit;

        case 'destroy':
            if (attempts()[1] > time() || !password_ok($_POST['password'] ?? null)) {
                attempts('fail');
                throw new Refused('Wrong password. The editor was not removed.', 403);
            }
            must(@unlink(__FILE__), 'Could not remove the editor. Delete it by hand.');
            $_SESSION = [];
            session_destroy();
            return [];
    }
    throw new Refused('Unknown request.', 400);
}

if (isset($_GET['api'])) {
    header('Content-Type: application/json; charset=utf-8');
    try {
        if (!$signedIn) {
            throw new Refused('Signed out. Reload the page to sign in.', 401);
        }
        $result = api((string) $_GET['api']) + ['ok' => true];
    } catch (Refused $x) {
        http_response_code($x->getCode() ?: 400);
        $result = ['error' => $x->getMessage()];
    }
    echo json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

/* ---- Page -------------------------------------------------------------- */

$paths = [
    'folder' => '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    'file' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
    'file-plus' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M9 15h6M12 18v-6"/>',
    'folder-plus' => '<path d="M12 10v6M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    'upload' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5M12 3v12"/>',
    'download' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
    'refresh' => '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
    'save' => '<path d="M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7M7 3v4a1 1 0 0 0 1 1h7"/>',
    'wrap' => '<path d="M3 6h18M3 12h15a3 3 0 1 1 0 6h-4"/><path d="m16 16-2 2 2 2M3 18h7"/>',
    'more' => '<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>',
    'back' => '<path d="m12 19-7-7 7-7M19 12H5"/>',
    'theme' => '<circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18Z" fill="currentColor"/>',
    'out' => '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    'trash' => '<path d="M3 6h18M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
];

function icon($name)
{
    global $paths;
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $paths[$name] . '</svg>';
}

$mark = '<svg class="mark" viewBox="0 0 100 100" aria-hidden="true" fill="currentColor"><path d="M58 2A48 48 0 0 0 58 98C28 80 28 20 58 2Z"/><path d="M58 15A35 35 0 0 1 58 85C92 71 92 29 58 15Z"/></svg>';
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Nib</title>
<link rel="icon" href="data:image/svg+xml,<?= rawurlencode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="-8 -8 116 116"><rect x="-8" y="-8" width="116" height="116" rx="24"/><path fill="#fff" d="M58 2A48 48 0 0 0 58 98C28 80 28 20 58 2Z"/><path fill="#fff" d="M58 15A35 35 0 0 1 58 85C92 71 92 29 58 15Z"/></svg>') ?>">
<style nonce="<?= e($nonce) ?>">
:root{--bg:#fff;--panel:#f6f6f5;--line:#e6e6e3;--ink:#0b0b0b;--soft:#6b6b68;--hover:#ededeb;--on:#0b0b0b;--onink:#fff;--bad:#b42318;color-scheme:light;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
:root[data-theme=dark]{--bg:#0b0b0b;--panel:#121212;--line:#262626;--ink:#f4f4f2;--soft:#9a9a96;--hover:#1d1d1d;--on:#f4f4f2;--onink:#0b0b0b;--bad:#ff8a80;color-scheme:dark}
*{box-sizing:border-box;margin:0;padding:0}
[hidden]{display:none!important}
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink);height:100vh;height:100dvh;overflow:hidden}
svg{width:18px;height:18px;flex:none}
button,input,a.btn{font:inherit;color:inherit}
button,a.btn{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:36px;padding:0 14px;border:1px solid var(--line);border-radius:999px;background:var(--bg);text-decoration:none;white-space:nowrap}
button:hover,a.btn:hover{background:var(--hover)}
button.primary{background:var(--on);color:var(--onink);border-color:var(--on)}
button.primary:hover{opacity:.85}
button:disabled{opacity:.4;cursor:default}
button.icon,a.btn.icon{width:36px;padding:0}
button.bare{border-color:transparent;background:transparent}
button.bare:hover{background:var(--hover)}
button.danger{color:var(--bad)}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
input[type=text],input[type=password],input[type=search]{width:100%;min-height:42px;padding:0 14px;border:1px solid var(--line);border-radius:12px;background:var(--bg)}
.mark{width:22px;height:22px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;letter-spacing:-.01em;white-space:nowrap}
.brand small{font-weight:400;color:var(--soft)}
/* sign in */
.gate{height:100%;overflow:auto;display:grid;place-items:center;padding:24px}
.card{width:100%;max-width:400px;display:flex;flex-direction:column;gap:16px}
.card h1{font-size:1.7rem;letter-spacing:-.03em;line-height:1.2;margin-top:14px}
.card p{color:var(--soft)}
.card code{font:13px var(--mono);background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px;display:block;overflow-x:auto;color:var(--ink)}
.card button{min-height:44px}
.error{color:var(--bad)!important}
/* app */
.app{height:100%;display:grid;grid-template-rows:auto 1fr;grid-template-columns:340px minmax(0,1fr)}
header{grid-column:1/-1;display:flex;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line);min-width:0}
header .root{flex:1;min-width:0;color:var(--soft);font:12px var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-left:10px}
header form{display:contents}
aside{display:flex;flex-direction:column;min-height:0;background:var(--panel);border-right:1px solid var(--line)}
aside.drop{outline:2px dashed var(--ink);outline-offset:-8px}
nav{display:flex;align-items:center;flex-wrap:wrap;gap:2px;padding:10px 12px 0;font:13px var(--mono)}
nav button{min-height:28px;padding:0 6px;border:0;border-radius:6px;background:transparent}
nav span{color:var(--soft)}
.tools{display:flex;gap:6px;padding:8px 12px}
.filter{padding:0 12px 8px}
.filter input{min-height:36px}
ul{list-style:none;overflow-y:auto;flex:1;padding:0 6px 20px;min-height:0}
li{display:flex;align-items:center;gap:4px;border-radius:10px}
li:hover{background:var(--hover)}
li.active{background:var(--on);color:var(--onink)}
li.active button{color:inherit}
li.active small{color:inherit;opacity:.7}
li .open{flex:1;min-width:0;justify-content:flex-start;text-align:left;border:0;border-radius:10px;background:transparent;padding:7px 8px;gap:12px}
li .open:hover{background:transparent}
li .open>span{display:block;min-width:0}
li b{display:block;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
li small{display:block;color:var(--soft);font-size:12px}
li .more{width:34px;padding:0;border:0;background:transparent}
.empty{color:var(--soft);text-align:center;padding:28px 12px}
main{display:flex;flex-direction:column;min-width:0;min-height:0}
.bar{display:flex;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line);min-width:0}
.bar h2{flex:1;min-width:0;font:600 14px var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar h2.dirty::after{content:" •  unsaved";color:var(--soft);font-weight:400}
.code{flex:1;display:flex;min-height:0;font:13.5px/21px var(--mono)}
.code pre{font:inherit;text-align:right;color:var(--soft);padding:12px 10px 40px 14px;border-right:1px solid var(--line);overflow:hidden;user-select:none;min-width:52px}
textarea{flex:1;min-width:0;border:0;outline:0;resize:none;background:var(--bg);color:var(--ink);font:inherit;padding:12px 14px;tab-size:4;white-space:pre;overflow:auto}
textarea.wrap{white-space:pre-wrap}
.status{display:flex;flex-wrap:wrap;gap:4px 18px;padding:6px 14px;border-top:1px solid var(--line);color:var(--soft);font:12px var(--mono)}
.welcome{margin:auto;text-align:center;color:var(--soft);padding:30px;max-width:380px}
.welcome .mark{width:54px;height:54px;color:var(--line)}
.welcome p{margin-top:14px}
#back{display:none}
dialog{margin:auto;width:min(420px,calc(100% - 32px));border:1px solid var(--line);border-radius:20px;background:var(--bg);color:var(--ink);padding:22px}
dialog::backdrop{background:#0008}
dialog h3{font-size:1.15rem;letter-spacing:-.02em;overflow-wrap:anywhere}
dialog p{color:var(--soft);margin-top:6px;overflow-wrap:anywhere}
dialog input{margin-top:14px}
dialog .row{display:flex;justify-content:flex-end;gap:8px;margin-top:20px;flex-wrap:wrap}
dialog .menu{display:flex;flex-direction:column;gap:8px;margin-top:16px}
dialog .menu>*{justify-content:flex-start;border-radius:12px;min-height:44px}
#toast{position:fixed;left:50%;bottom:22px;translate:-50% 0;background:var(--on);color:var(--onink);padding:10px 18px;border-radius:999px;font-size:14px;max-width:calc(100% - 32px);z-index:5;box-shadow:0 8px 30px #0004}
#toast:empty{display:none}
#toast.bad{background:var(--bad);color:var(--bg);border-radius:14px}
@media(max-width:760px){
  .app{grid-template-columns:minmax(0,1fr)}
  header .root{visibility:hidden}
  .brand small{display:none}
  aside{border-right:0}
  main{display:none}
  .editing aside{display:none}
  .editing main{display:flex}
  #back{display:inline-flex}
  .bar{padding:8px 10px;gap:4px}
  #save span{display:none}
}
</style>
<script nonce="<?= e($nonce) ?>">(function(){var t;try{t=localStorage.getItem('nib-theme')}catch(e){}document.documentElement.dataset.theme=t||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')})();</script>
</head>
<body>
<?php if (!$ready) : ?>
<div class="gate"><div class="card">
  <span class="brand"><?= $mark ?> Nib <small>by NXG Codes</small></span>
  <h1>Set a password first</h1>
  <p>Open this file on your server and fill in the <b>PASSWORD</b> line near the top. Use at least 10 characters.</p>
  <code>const PASSWORD = 'choose-a-long-password';</code>
  <p>To keep the password unreadable in the file, paste a hash instead:</p>
  <code>php -r "echo password_hash('your password', PASSWORD_DEFAULT);"</code>
  <p>Then reload this page.</p>
</div></div>
<?php elseif (!$signedIn) : ?>
<div class="gate"><form class="card" method="post" action="<?= e($self) ?>">
  <span class="brand"><?= $mark ?> Nib <small>by NXG Codes</small></span>
  <h1>Sign in</h1>
  <input type="hidden" name="do" value="login">
  <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
  <input type="password" name="password" placeholder="Password" aria-label="Password" autocomplete="current-password" required autofocus>
  <?php if ($error) : ?><p class="error" role="alert"><?= e($error) ?></p><?php endif ?>
  <button class="primary">Sign in</button>
  <?php if (!$https) : ?><p>This connection is not encrypted. Use HTTPS if you can.</p><?php endif ?>
</form></div>
<?php else : ?>
<div class="app" id="app" data-csrf="<?= e($_SESSION['csrf']) ?>" data-root="<?= e(basename(root_dir()) ?: '/') ?>">
  <header>
    <span class="brand"><?= $mark ?> Nib <small>by NXG Codes</small></span>
    <span class="root" title="<?= e(root_dir()) ?>"><?= e(root_dir() ?: '/') ?></span>
    <button class="icon bare" id="theme" title="Light or dark" aria-label="Light or dark"><?= icon('theme') ?></button>
    <button class="icon bare" id="destroy" title="Remove editor from server" aria-label="Remove editor from server"><?= icon('trash') ?></button>
    <form method="post" action="<?= e($self) ?>">
      <input type="hidden" name="do" value="logout">
      <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
      <button class="icon bare" title="Sign out" aria-label="Sign out"><?= icon('out') ?></button>
    </form>
  </header>
  <aside id="side">
    <nav id="crumbs" aria-label="Folder"></nav>
    <div class="tools">
      <button class="icon" id="newfile" title="New file" aria-label="New file"><?= icon('file-plus') ?></button>
      <button class="icon" id="newdir" title="New folder" aria-label="New folder"><?= icon('folder-plus') ?></button>
      <button id="upbtn"><?= icon('upload') ?>Upload</button>
      <button class="icon" id="reload" title="Refresh" aria-label="Refresh"><?= icon('refresh') ?></button>
      <input type="file" id="files" multiple hidden>
    </div>
    <div class="filter"><input type="search" id="filter" placeholder="Filter this folder" aria-label="Filter this folder"></div>
    <ul id="list"></ul>
  </aside>
  <main>
    <div class="welcome" id="welcome"><?= $mark ?><p>Pick a file to edit it. Drop files on the list to upload them.</p></div>
    <div class="bar" id="bar" hidden>
      <button class="icon bare" id="back" aria-label="Back to files"><?= icon('back') ?></button>
      <h2 id="name"></h2>
      <button class="icon" id="wrap" title="Wrap long lines" aria-label="Wrap long lines" aria-pressed="false"><?= icon('wrap') ?></button>
      <a class="btn icon" id="download" title="Download" aria-label="Download"><?= icon('download') ?></a>
      <button class="primary" id="save" title="Ctrl+S"><?= icon('save') ?><span>Save</span></button>
    </div>
    <div class="code" id="code" hidden><pre id="gutter" aria-hidden="true"></pre><textarea id="text" spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off" aria-label="File contents"></textarea></div>
    <div class="status" id="status" hidden><span id="pos"></span><span id="eol"></span><span id="ro"></span></div>
  </main>
</div>
<dialog id="dlg"></dialog>
<div id="toast" role="status"></div>
<template id="i-folder"><?= icon('folder') ?></template>
<template id="i-file"><?= icon('file') ?></template>
<template id="i-more"><?= icon('more') ?></template>
<script nonce="<?= e($nonce) ?>">
'use strict';
(() => {
const $ = id => document.getElementById(id);
const app = $('app'), list = $('list'), text = $('text'), gutter = $('gutter'), dlg = $('dlg');
let dir = '', items = [], open = null, lines = 0, toastTimer;

const join = (a, b) => a ? a + '/' + b : b;
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
const icon = id => $('i-' + id).content.cloneNode(true);
const size = n => n == null ? '' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
const when = t => t ? new Date(t * 1000).toLocaleString(undefined, {day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit'}) : '';

function toast(message, bad) {
  const t = $('toast'); t.textContent = message; t.className = bad ? 'bad' : '';
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.textContent = '', bad ? 6000 : 2500);
}

async function api(name, params = {}, post = true) {
  let url = '?api=' + name, init = {headers: {'X-CSRF-Token': app.dataset.csrf}};
  if (post) { init.method = 'POST'; init.body = new FormData(); for (const k in params) init.body.append(k, params[k]); }
  else url += '&' + new URLSearchParams(params);
  let res, data;
  try { res = await fetch(url, init); data = await res.json(); }
  catch { throw Object.assign(new Error('The server did not answer properly.'), {status: 0}); }
  if (!res.ok) throw Object.assign(new Error(data.error || 'Request failed.'), {status: res.status});
  return data;
}

/* One dialog for every question. Resolves with the typed value, true, or null if cancelled. */
function ask({title, note, value, type = 'text', ok = 'OK', danger, menu}) {
  return new Promise(done => {
    let answer = null;
    const input = value === undefined ? null : el('input', {type, value, autocomplete: 'off'});
    const form = el('form', {method: 'dialog'}, el('h3', {textContent: title}));
    if (note) form.append(el('p', {textContent: note}));
    if (input) form.append(input);
    if (menu) form.append(el('div', {className: 'menu'}, ...menu.map(([label, key, cls]) =>
      el('button', {type: 'button', textContent: label, className: cls || '', onclick: () => { answer = key; dlg.close(); }}))));
    const row = el('div', {className: 'row'}, el('button', {type: 'button', textContent: 'Cancel', onclick: () => dlg.close()}));
    if (!menu) row.append(el('button', {textContent: ok, className: danger ? 'danger' : 'primary'}));
    form.append(row);
    form.onsubmit = e => { e.preventDefault(); if (input && !input.value) return; answer = input ? input.value : true; dlg.close(); };
    dlg.replaceChildren(form);
    dlg.onclose = () => done(answer);
    dlg.showModal();
    if (input) { input.focus(); const dot = input.value.lastIndexOf('.'); input.setSelectionRange(0, dot > 0 ? dot : input.value.length); }
  });
}

/* Run an action and show what went wrong, if anything. */
const attempt = async fn => { try { await fn(); return true; } catch (e) { toast(e.message, true); return false; } };

async function show(path) {
  try { items = (await api('list', {path}, false)).items; }
  catch (e) { toast(e.message, true); if (path) return show(''); return; }
  if (path !== dir) $('filter').value = '';
  dir = path;
  history.replaceState(null, '', '#' + encodeURIComponent(dir));
  const crumbs = [el('button', {textContent: app.dataset.root, onclick: () => show('')})];
  dir.split('/').filter(Boolean).forEach((part, i, all) =>
    crumbs.push(el('span', {textContent: '/'}), el('button', {textContent: part, onclick: () => show(all.slice(0, i + 1).join('/'))})));
  $('crumbs').replaceChildren(...crumbs);
  render();
}

function render() {
  const q = $('filter').value.toLowerCase();
  const shown = items.filter(f => f.name.toLowerCase().includes(q));
  list.replaceChildren(...shown.map(f => {
    const path = join(dir, f.name);
    const meta = [f.blocked ? 'link outside the folder' : f.me ? 'this editor' : f.link ? 'link' : '', size(f.size), when(f.mtime), f.mode].filter(Boolean).join(' · ');
    const main = el('button', {className: 'open', title: f.name, onclick: () => f.blocked || f.me ? toast(f.me ? 'This is the editor itself.' : 'This link points outside the allowed folder.', true) : f.dir ? show(path) : edit(path)},
      icon(f.dir ? 'folder' : 'file'), el('span', {}, el('b', {textContent: f.name}), el('small', {textContent: meta})));
    const li = el('li', {}, main);
    if (!f.me) li.append(el('button', {className: 'more', title: 'Actions', ariaLabel: 'Actions for ' + f.name, onclick: () => actions(f, path)}, icon('more')));
    if (open && open.path === path) li.className = 'active';
    return li;
  }));
  if (!shown.length) list.append(el('p', {className: 'empty', textContent: items.length ? 'Nothing matches.' : 'This folder is empty.'}));
}

/* ---- editor ---- */
const dirty = () => open && text.value !== open.saved;
const leave = async () => !dirty() || await ask({title: 'Discard changes?', note: open.path + ' has changes that are not saved.', ok: 'Discard', danger: true});

function view(on) {
  $('welcome').hidden = on; $('bar').hidden = $('code').hidden = $('status').hidden = !on;
  app.classList.toggle('editing', on);
}
function close() { open = null; text.value = ''; view(false); render(); }

async function edit(path) {
  if (open && open.path === path) { view(true); return; }
  if (!await leave()) return;
  await attempt(async () => {
    const d = await api('read', {path}, false);
    text.value = d.content;
    open = {path, version: d.version, crlf: d.crlf, saved: text.value};
    text.readOnly = !d.writable;
    $('name').textContent = path; $('name').title = path;
    $('download').href = '?api=download&path=' + encodeURIComponent(path);
    $('eol').textContent = d.crlf ? 'CRLF' : 'LF';
    $('ro').textContent = d.writable ? '' : 'read only';
    view(true); render();
    text.setSelectionRange(0, 0); text.scrollTop = text.scrollLeft = 0;
    update(true); cursor();
  });
}

function update(force) {
  const n = text.value.split('\n').length;
  if (force || n !== lines) { lines = n; gutter.textContent = Array.from({length: n}, (_, i) => i + 1).join('\n'); }
  gutter.scrollTop = text.scrollTop;
  $('name').classList.toggle('dirty', !!dirty());
  $('save').disabled = !dirty();
}
function cursor() {
  const before = text.value.slice(0, text.selectionStart).split('\n');
  $('pos').textContent = 'Ln ' + before.length + ', Col ' + (before[before.length - 1].length + 1);
}

async function save(force) {
  if (!open || text.readOnly || (!force && !dirty())) return;
  const file = open, content = text.value;
  try {
    const d = await api('save', {path: file.path, content, version: file.version, crlf: file.crlf ? '1' : '', force: force ? '1' : ''});
    file.version = d.version; file.saved = content;
    update(); toast('Saved'); show(dir);
  } catch (e) {
    if (e.status !== 409) return toast(e.message, true);
    if (await ask({title: 'Changed on the server', note: e.message + ' Saving now replaces that newer version.', ok: 'Save anyway', danger: true})) save(true);
  }
}

/* ---- file actions ---- */
async function actions(f, path) {
  const menu = [['Rename', 'rename'], ['Permissions (' + f.mode + ')', 'chmod'], ['Delete', 'delete', 'danger']];
  if (!f.dir) menu.unshift(['Download', 'download']);
  const what = await ask({title: f.name, menu});
  const affects = open && (open.path === path || open.path.startsWith(path + '/'));
  if (what === 'download') location.href = '?api=download&path=' + encodeURIComponent(path);
  if (what === 'rename') {
    if (affects && !await leave()) return;
    const name = await ask({title: 'Rename', value: f.name, ok: 'Rename'});
    if (name && name !== f.name && await attempt(() => api('rename', {path, name}))) { if (affects) close(); show(dir); }
  }
  if (what === 'chmod') {
    const mode = await ask({title: 'Permissions', note: 'Three digits, such as 644 for files or 755 for folders.', value: f.mode, ok: 'Change'});
    if (mode && await attempt(() => api('chmod', {path, mode}))) show(dir);
  }
  if (what === 'delete') {
    const full = f.dir && !f.link;
    const sure = full
      ? await ask({title: 'Delete folder', note: 'Everything inside "' + f.name + '" will be deleted. Type the folder name to confirm.', value: '', ok: 'Delete', danger: true}) === f.name
      : await ask({title: 'Delete ' + f.name + '?', note: 'This cannot be undone.', ok: 'Delete', danger: true});
    if (sure && await attempt(() => api('delete', {path}))) { if (affects) close(); toast('Deleted'); show(dir); }
  }
}

async function create(kind) {
  const name = await ask({title: kind === 'mkdir' ? 'New folder' : 'New file', value: '', ok: 'Create'});
  if (!name) return;
  if (await attempt(() => api(kind, {path: dir, name}))) { await show(dir); if (kind === 'mkfile') edit(join(dir, name)); }
}

async function upload(files) {
  const target = dir;
  let done = 0;
  for (const file of files) {
    toast('Uploading ' + file.name);
    try { await api('upload', {path: target, file}); done++; }
    catch (e) {
      if (e.status === 409 && await ask({title: 'Replace ' + file.name + '?', note: e.message, ok: 'Replace', danger: true})) {
        if (await attempt(() => api('upload', {path: target, file, force: '1'}))) done++;
      } else if (e.status !== 409) toast(file.name + ': ' + e.message, true);
    }
  }
  if (done) toast(done === 1 ? '1 file uploaded' : done + ' files uploaded');
  show(dir);
}

/* ---- wiring ---- */
$('newfile').onclick = () => create('mkfile');
$('newdir').onclick = () => create('mkdir');
$('reload').onclick = () => show(dir);
$('upbtn').onclick = () => $('files').click();
$('files').onchange = async e => { await upload([...e.target.files]); e.target.value = ''; };
$('filter').oninput = render;
$('save').onclick = () => save(false);
$('back').onclick = () => app.classList.remove('editing');
$('wrap').onclick = () => {
  const on = text.classList.toggle('wrap');
  text.wrap = on ? 'soft' : 'off'; gutter.hidden = on; $('wrap').setAttribute('aria-pressed', on);
};
$('theme').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('nib-theme', next); } catch {}
};
$('destroy').onclick = async () => {
  const password = await ask({title: 'Remove the editor?', note: 'This deletes the editor file from the server. Your other files stay. Enter your password to confirm.', value: '', type: 'password', ok: 'Remove editor', danger: true});
  if (password && await attempt(() => api('destroy', {password}))) {
    open = null;
    document.body.replaceChildren(el('div', {className: 'gate'}, el('div', {className: 'card'}, el('h1', {textContent: 'The editor is gone'}), el('p', {textContent: 'The file was deleted from your server. You can close this tab.'}))));
  }
};
text.oninput = () => { update(); cursor(); };
text.onscroll = () => gutter.scrollTop = text.scrollTop;
text.onkeyup = text.onclick = cursor;
let tabMoves = false;
text.onkeydown = e => {
  if (e.key === 'Escape') { tabMoves = true; return; }       // Esc then Tab leaves the editor
  if (e.key === 'Tab' && !tabMoves && !e.shiftKey && !text.readOnly) { e.preventDefault(); document.execCommand('insertText', false, '\t'); }
  tabMoves = false;
};
addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); save(false); } });
addEventListener('beforeunload', e => { if (dirty()) e.preventDefault(); });
const side = $('side');
side.ondragover = e => { e.preventDefault(); side.classList.add('drop'); };
side.ondragleave = e => { if (!side.contains(e.relatedTarget)) side.classList.remove('drop'); };
side.ondrop = e => { e.preventDefault(); side.classList.remove('drop'); upload([...e.dataTransfer.files]); };

let start = '';
try { start = decodeURIComponent(location.hash.slice(1)); } catch {}
show(start);
})();
</script>
<?php endif ?>
</body>
</html>
