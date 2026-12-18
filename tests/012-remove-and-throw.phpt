--TEST--
CURLOPT_OPENSOCKETFUNCTION: no address is tried after a callback that removed itself threw
--EXTENSIONS--
curl
curl_hardening
--SKIPIF--
<?php
require __DIR__ . '/skipif_uri.inc';
?>
--FILE--
<?php
require __DIR__ . '/uri.inc';

/* A listening socket that never answers, on the second address of the host:
 * once the callback has thrown on the first one, libcurl moves on to it within
 * the same curl_exec() call. A connection shows in the backlog. */
$server = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) explode(':', stream_socket_get_name($server, false))[1];

$calls = 0;
$ch = curl_init("http://example.test:{$port}/");
curl_setopt($ch, CURLOPT_RESOLVE, ["example.test:{$port}:127.0.0.2,127.0.0.1"]);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_PROXY, '');
curl_setopt($ch, CURLOPT_TIMEOUT_MS, 500);
curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $handle, Uri\Rfc3986\Uri $uri) use (&$calls): bool {
    $calls++;
    var_dump($uri->getHost());
    curl_setopt($handle, CURLOPT_OPENSOCKETFUNCTION, null);
    throw new Exception('refused');
});

try {
    var_dump(curl_exec($ch));
} catch (Exception $e) {
    echo $e::class, ': ', $e->getMessage(), PHP_EOL;
}
var_dump(curl_errno($ch) === CURLE_COULDNT_CONNECT);
var_dump(@stream_socket_accept($server, 0));

echo "\nThe callback is removed for the next transfer, which connects unvetted\n";
curl_setopt($ch, CURLOPT_URL, "http://127.0.0.1:{$port}/");
var_dump(curl_exec($ch), curl_errno($ch) === CURLE_OPERATION_TIMEDOUT, $calls);
var_dump(is_resource(@stream_socket_accept($server, 0)));

echo "Done";
?>
--EXPECT--
string(9) "127.0.0.2"
Exception: refused
bool(true)
bool(false)

The callback is removed for the next transfer, which connects unvetted
bool(false)
bool(true)
int(1)
bool(true)
Done
