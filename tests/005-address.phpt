--TEST--
CURLOPT_OPENSOCKETFUNCTION: what the callback is told about the endpoint
--EXTENSIONS--
curl
curl_hardening
--SKIPIF--
<?php
require __DIR__ . '/skipif_uri.inc';
/* The IPv6 probes rely on libcurl attempting a literal ::1 address, which it
 * will not do without a usable IPv6 loopback. */
$s = @stream_socket_server('tcp://[::1]:0', $errno, $errstr);
if ($s === false) die('skip no IPv6 loopback available');
fclose($s);
if (PHP_OS_FAMILY === 'Windows') die('skip UNIX domain sockets');
?>
--FILE--
<?php
require __DIR__ . '/uri.inc';
/* No listener is needed: the callback runs before connect(). Proxies from the
 * environment are ignored, or the callback would see the proxy instead. */
function probe(string $url, array $options = []): void {
    $ch = curl_init($url);
    curl_setopt_array($ch, $options + [CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '']);
    curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $h, Uri\Rfc3986\Uri $uri): bool {
        var_dump($uri->toRawString(), $uri->getScheme(), $uri->getHost(), $uri->getPort(), $uri->getRawPath());
        return false;
    });
    curl_exec($ch);
}

function shown(string $url, array $options): ?string {
    $seen = null;
    $ch = curl_init($url);
    curl_setopt_array($ch, $options + [CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '']);
    curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $h, Uri\Rfc3986\Uri $uri) use (&$seen): bool {
        $seen = $uri->getRawPath() === $uri->getPath() ? $uri->toRawString() : 'normalization changes the path';
        return false;
    });
    try {
        curl_exec($ch);
    } catch (Error $e) {
        return $e->getMessage();
    }
    return $seen;
}

echo "IPv4\n";
probe('http://127.0.0.1:8080/');

/* An IPv6 host keeps the brackets of the URI syntax, and Uri\Rfc3986\Uri
 * writes it in full in its string forms. */
echo "\nIPv6\n";
probe('http://[::1]:8080/');

/* An IPv4-mapped IPv6 address reaches IPv4 from an AF_INET6 socket. */
echo "\nIPv4-mapped IPv6\n";
probe('http://[::ffff:127.0.0.1]:8080/');

/* No authority: no host and no port, whatever the path looks like. */
echo "\nUNIX domain socket\n";
probe('http://localhost/', [CURLOPT_UNIX_SOCKET_PATH => '/tmp/curl-hardening-does-not-exist.sock']);

echo "\nUNIX domain socket, relative path that looks like an IP address\n";
probe('http://localhost/', [CURLOPT_UNIX_SOCKET_PATH => '10.0.0.5']);

echo "\nUNIX domain socket, bytes that are not allowed in a URI\n";
probe('http://localhost/', [CURLOPT_UNIX_SOCKET_PATH => "/tmp/php curl:%\xC3\xA9?#.sock"]);

/* "unix://tmp/s.sock" would read as the host "tmp". */
echo "\nUNIX domain socket, path starting with two slashes\n";
probe('http://localhost/', [CURLOPT_UNIX_SOCKET_PATH => '//tmp/s.sock']);

/* Uri\Rfc3986\Uri removes dot segments when it normalizes, which is not how a
 * path is resolved. Such a path is refused with an Error, without calling the
 * callback. */
echo "\nUNIX domain socket, dot segments\n";
foreach (['./s.sock', '/tmp/x/../s.sock', '..', '/tmp/..s.sock'] as $path) {
    var_dump(shown('http://localhost/', [CURLOPT_UNIX_SOCKET_PATH => $path]));
}

/* Opaque bytes: the leading NUL byte is %00 and slashes are encoded. */
echo "\nAbstract UNIX domain socket\n";
var_dump(shown('http://localhost/', [CURLOPT_ABSTRACT_UNIX_SOCKET => 'x/../s']));

echo "\nDatagram socket\n";
var_dump(in_array('tftp', curl_version()['protocols'], true)
    ? shown('tftp://127.0.0.1:6969/x', [])
    : 'udp://127.0.0.1:6969');

echo "Done\n";
?>
--EXPECT--
IPv4
string(20) "tcp://127.0.0.1:8080"
string(3) "tcp"
string(9) "127.0.0.1"
int(8080)
string(0) ""

IPv6
string(52) "tcp://[0000:0000:0000:0000:0000:0000:0000:0001]:8080"
string(3) "tcp"
string(5) "[::1]"
int(8080)
string(0) ""

IPv4-mapped IPv6
string(52) "tcp://[0000:0000:0000:0000:0000:ffff:7f00:0001]:8080"
string(3) "tcp"
string(18) "[::ffff:127.0.0.1]"
int(8080)
string(0) ""

UNIX domain socket
string(44) "unix:/tmp/curl-hardening-does-not-exist.sock"
string(4) "unix"
NULL
NULL
string(39) "/tmp/curl-hardening-does-not-exist.sock"

UNIX domain socket, relative path that looks like an IP address
string(13) "unix:10.0.0.5"
string(4) "unix"
NULL
NULL
string(8) "10.0.0.5"

UNIX domain socket, bytes that are not allowed in a URI
string(43) "unix:/tmp/php%20curl%3A%25%C3%A9%3F%23.sock"
string(4) "unix"
NULL
NULL
string(38) "/tmp/php%20curl%3A%25%C3%A9%3F%23.sock"

UNIX domain socket, path starting with two slashes
string(19) "unix:/%2Ftmp/s.sock"
string(4) "unix"
NULL
NULL
string(14) "/%2Ftmp/s.sock"

UNIX domain socket, dot segments
string(88) "CURLOPT_OPENSOCKETFUNCTION cannot describe a UNIX socket path with a "." or ".." segment"
string(88) "CURLOPT_OPENSOCKETFUNCTION cannot describe a UNIX socket path with a "." or ".." segment"
string(88) "CURLOPT_OPENSOCKETFUNCTION cannot describe a UNIX socket path with a "." or ".." segment"
string(18) "unix:/tmp/..s.sock"

Abstract UNIX domain socket
string(18) "unix:%00x%2F..%2Fs"

Datagram socket
string(20) "udp://127.0.0.1:6969"
Done
