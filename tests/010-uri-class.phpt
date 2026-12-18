--TEST--
CURLOPT_OPENSOCKETFUNCTION: before PHP 8.5, Uri\Rfc3986\Uri is a userland class
--EXTENSIONS--
curl
curl_hardening
--SKIPIF--
<?php
if (PHP_VERSION_ID >= 80500) die('skip Uri\Rfc3986\Uri is native');
?>
--FILE--
<?php
$reject = false;

function handle(): CurlHandle {
    $ch = curl_init('http://127.0.0.1:1/');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '']);
    return $ch;
}

echo "Without the class, the option is refused rather than left unenforced\n";
$ch = handle();
try {
    curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, fn () => true);
} catch (Error $e) {
    echo $e::class, ': ', $e->getMessage(), "\n";
}
/* An exception already pending, here from an error handler on an earlier
 * option, does not hide it: it becomes the previous one. */
set_error_handler(function (int $no, string $message) { throw new ErrorException($message); });
try {
    curl_setopt_array($ch, [CURLOPT_SSL_VERIFYHOST => 1, CURLOPT_OPENSOCKETFUNCTION => fn () => true]);
} catch (Error $e) {
    echo $e::class, ' <- ', $e->getPrevious() ? $e->getPrevious()::class : 'none', "\n";
}
restore_error_handler();
/* An invalid callback is reported as such, without looking for the class. */
try {
    curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, 42);
} catch (TypeError $e) {
    echo $e::class, "\n";
}
/* Removing the option needs no class. */
var_dump(curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, null));

echo "\nThe class is autoloaded\n";
spl_autoload_register(function (string $class): void {
    echo "autoload($class)\n";
    eval('namespace Uri\Rfc3986; final class Uri {
        public function __construct(public readonly string $uri, ?self $baseUrl = null) {
            if ($GLOBALS["reject"]) throw new \RuntimeException("rejected");
        }
    }');
});
$ch = handle();
curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $handle, Uri\Rfc3986\Uri $uri): bool {
    var_dump($uri->uri);
    return false;
});
var_dump(curl_exec($ch));
var_dump(curl_errno($ch) === CURLE_COULDNT_CONNECT);

echo "\nAn exception from its constructor refuses the connection and propagates\n";
$reject = true;
$ch = handle();
curl_setopt($ch, CURLOPT_OPENSOCKETFUNCTION, function (CurlHandle $handle, Uri\Rfc3986\Uri $uri): bool {
    echo "not reached\n";
    return true;
});
try {
    curl_exec($ch);
} catch (RuntimeException $e) {
    echo $e::class, ': ', $e->getMessage(), "\n";
}
var_dump(curl_errno($ch) === CURLE_COULDNT_CONNECT);
echo "Done\n";
?>
--EXPECT--
Without the class, the option is refused rather than left unenforced
Error: CURLOPT_OPENSOCKETFUNCTION requires the Uri\Rfc3986\Uri class, which is native as of PHP 8.5: load a polyfill of it on earlier versions
Error <- ErrorException
TypeError
bool(true)

The class is autoloaded
autoload(Uri\Rfc3986\Uri)
string(17) "tcp://127.0.0.1:1"
bool(false)
bool(true)

An exception from its constructor refuses the connection and propagates
RuntimeException: rejected
bool(true)
Done
