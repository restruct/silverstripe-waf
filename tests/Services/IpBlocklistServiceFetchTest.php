<?php

namespace Restruct\SilverStripe\Waf\Tests\Services;

use PHPUnit\Framework\TestCase;
use Restruct\SilverStripe\Waf\Services\IpBlocklistService;

/**
 * IpBlocklistService::fetchUrl() must not raise deprecations on current PHP versions.
 *
 * PHP 8.5 deprecates curl_close() (a no-op since 8.0), and a live site logged that deprecation
 * on every blocklist sync. The fetch runs here against a local file:// URL, so no network is
 * involved; only the cURL handle's lifecycle is exercised.
 */
class IpBlocklistServiceFetchTest extends TestCase
{
    public function testFetchingABlocklistRaisesNoDeprecation(): void
    {
        if (!function_exists('curl_init')) {
            $this->markTestSkipped('cURL is not available');
        }

        $file = tempnam(sys_get_temp_dir(), 'waf-fetch-');
        file_put_contents($file, "192.0.2.0/24\n");

        # A subclass to reach the protected method without ReflectionMethod::setAccessible(),
        # which PHP 8.5 deprecates as well
        $service = new class extends IpBlocklistService {
            public function fetch(string $url): string|false
            {
                return $this->fetchUrl($url);
            }
        };

        $deprecations = [];
        set_error_handler(function (int $errno, string $errstr) use (&$deprecations): bool {
            $deprecations[] = $errstr;
            return true;
        }, E_DEPRECATED | E_USER_DEPRECATED);

        try {
            $service->fetch('file://' . $file);
        } finally {
            restore_error_handler();
            unlink($file);
        }

        $this->assertSame([], $deprecations, 'fetchUrl() raised a deprecation');
    }
}
