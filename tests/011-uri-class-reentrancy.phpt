--TEST--
CURLOPT_OPENSOCKETFUNCTION: a userland Uri\Rfc3986\Uri cannot disarm the filter
--EXTENSIONS--
curl
curl_hardening
--SKIPIF--
<?php
if (PHP_VERSION_ID >= 80500) die('skip Uri\Rfc3986\Uri is native');
?>
--FILE--
<?php
/* Before PHP 8.5 the constructor of Uri\Rfc3986\Uri is userland code, which
 * runs inside libcurl's callback: it is held to the same rules as the callback. */
namespace Uri\Rfc3986 {
    final class Uri {
        public function __construct(public readonly string $uri, ?self $baseUrl = null) {
            ($GLOBALS['during_construction'])();
        }
    }
}

namespace {
    function attempt(string $title, callable $during): void {
        echo "\n$title\n";
        $GLOBALS['during_construction'] = static function () {};
        $ch = $GLOBALS['ch'] = curl_init('http://127.0.0.1:1/');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '']);
        curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $handle, Uri\Rfc3986\Uri $uri): bool {
            echo "original callback: {$uri->uri}\n";
            return false;
        });
        $GLOBALS['during_construction'] = static function () use ($during, $ch) {
            try {
                $during($ch);
            } catch (Error $e) {
                echo $e->getMessage(), "\n";
            }
        };
        var_dump(curl_exec($ch));
        var_dump(curl_errno($ch) === CURLE_COULDNT_CONNECT);
        $GLOBALS['during_construction'] = static function () {};
    }

    attempt('Removing the option: the callback it was built for still runs',
        fn ($ch) => curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, null));
    attempt('Replacing the option: likewise',
        fn ($ch) => curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, fn () => true));
    attempt('curl_reset() is refused, as from the callback',
        fn ($ch) => curl_reset($ch));
    attempt('curl_close() is refused, as from the callback',
        fn ($ch) => curl_close($ch));

    echo "Done\n";
}
?>
--EXPECT--

Removing the option: the callback it was built for still runs
original callback: tcp://127.0.0.1:1
bool(false)
bool(true)

Replacing the option: likewise
original callback: tcp://127.0.0.1:1
bool(false)
bool(true)

curl_reset() is refused, as from the callback
curl_reset(): Attempt to reset cURL handle from a callback
original callback: tcp://127.0.0.1:1
bool(false)
bool(true)

curl_close() is refused, as from the callback
curl_close(): Attempt to close cURL handle from a callback
original callback: tcp://127.0.0.1:1
bool(false)
bool(true)
Done
