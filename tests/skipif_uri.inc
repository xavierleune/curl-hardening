<?php
if (PHP_VERSION_ID < 80500 && !is_file((string) getenv('URI_POLYFILL'))) {
    die('skip Uri\Rfc3986\Uri is not native before PHP 8.5: set URI_POLYFILL to a file that loads a polyfill of it');
}
