<?php
/* Uri\Rfc3986\Uri is native as of PHP 8.5. Before that, the tests need a
 * userland implementation: set URI_POLYFILL to a file that loads one, such as
 * the bootstrap.php of symfony/polyfill-php85. */
if (!class_exists('Uri\Rfc3986\Uri')) {
    require_once getenv('URI_POLYFILL');
}
