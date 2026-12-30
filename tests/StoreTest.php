<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use PHPUnit\Framework\TestCase;
use UlinziLogs\Agent;
use UlinziLogs\Blocklist;
use UlinziLogs\Client;
use UlinziLogs\Store;

final class StoreTest extends TestCase
{
    private string $home;
    private string $dir;

    protected function setUp(): void
    {
        $this->home = sys_get_temp_dir() . '/ulinzi-test-' . bin2hex(random_bytes(8));
        mkdir($this->home, 0700);
        $this->dir = $this->home . '/state';
    }

    /** Removes only what these tests make, by name, and never follows a link. */
    protected function tearDown(): void
    {
        if (is_link($this->dir)) {
            unlink($this->dir);
        } elseif (is_dir($this->dir)) {
            foreach (['k', 'my-key'] as $key) {
                foreach (['blocks', 'link', 'refresh'] as $name) {
                    foreach (['json', 'lock'] as $kind) {
                        $file = $this->dir . '/' . substr(hash('sha256', $key), 0, 16) . "-{$name}.{$kind}";
                        if (is_file($file)) {
                            unlink($file);
                        }
                    }
                }
            }
            rmdir($this->dir);
        }
        if (is_dir($this->home . '/elsewhere')) {
            rmdir($this->home . '/elsewhere');
        }
        rmdir($this->home);
    }

    public function testRemembersAndKeepsKeysOutOfFileNames(): void
    {
        (new Store($this->dir, 'my-key'))->update('blocks', static fn (): array => ['on' => true]);
        self::assertSame(['on' => true], (new Store($this->dir, 'my-key'))->read('blocks'));
        self::assertSame([], (new Store($this->dir, 'other'))->read('blocks'));
        self::assertStringNotContainsString('my-key', implode(' ', scandir($this->dir) ?: []));
        self::assertSame('0700', substr(sprintf('%o', (int) fileperms($this->dir)), -4));
    }

    public function testRefusesAFolderThatIsReallyALink(): void
    {
        mkdir($this->home . '/elsewhere');
        symlink($this->home . '/elsewhere', $this->dir);
        self::assertFalse((new Store($this->dir, 'k'))->usable());
    }

    public function testBlockListDecidesAndNeverTouchesPrivateAddresses(): void
    {
        $store = new Store($this->dir, 'k');
        $store->update('blocks', static fn (): array => ['on' => true, 'pulled' => time(), 'ips' => ['41.90.1.2']]);
        $list = new Blocklist(new Client('k', 'app', 'http://127.0.0.1:1/v1/ingest', 0.2, $store), $store);
        self::assertTrue($list->enabled());
        self::assertTrue($list->isBlocked('41.90.1.2'));
        self::assertFalse($list->isBlocked('41.90.1.3'));
        $list->add('41.90.1.3');
        $list->add('10.0.0.1');
        self::assertTrue($list->isBlocked('41.90.1.3'));
        self::assertFalse($list->isBlocked('10.0.0.1'));
    }

    public function testStopsTryingWhenTheServerIsDownAndLetsVisitorsIn(): void
    {
        $log = ini_set('error_log', '/dev/null');
        $agent = new Agent(['api_key' => 'k', 'ingest_url' => 'http://127.0.0.1:1/v1/ingest', 'storage_path' => $this->dir, 'timeout' => 0.3]);
        (new Store($this->dir, 'k'))->update('blocks', static fn (): array => ['on' => true, 'pulled' => time()]);
        $request = $agent->describe('GET', 'http://x.io/', [], '41.90.1.2', null, null);
        for ($i = 0; $i < 5; $i++) {
            self::assertSame([null, null], $agent->check($request));
        }
        self::assertSame(3, (new Store($this->dir, 'k'))->read('link')['failures']);
        ini_set('error_log', (string) $log);
    }

    public function testBodies(): void
    {
        $raw = static fn (string $text): callable => static fn (int $limit): string => substr($text, 0, $limit);
        self::assertSame([['a' => 1], null], Agent::body('application/json; charset=utf-8', null, $raw('{"a":1}')));
        self::assertSame([['q' => "' OR 1=1"], null], Agent::body('application/x-www-form-urlencoded', ['q' => "' OR 1=1"], $raw('')));
        self::assertSame([null, '4d5a'], Agent::body('application/octet-stream', null, $raw('MZ')));
        self::assertSame([null, null], Agent::body('text/plain', null, $raw(str_repeat('a', 70000))));
        self::assertSame([null, null], Agent::body('', null, $raw('')));

        $file = $this->home . '/upload';
        file_put_contents($file, 'MZfake');
        [, $prefix] = Agent::body('multipart/form-data; boundary=x', null, $raw(''), [['path' => $file, 'name' => "a\"\r\n.jpg", 'type' => 'image/jpeg']]);
        unlink($file);
        self::assertSame("--upload\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a___.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nMZfake", hex2bin((string) $prefix));
    }
}
