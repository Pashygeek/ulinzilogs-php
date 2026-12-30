<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use UlinziLogs\ClientIp;

final class ClientIpTest extends TestCase
{
    /** @return array<string, array{array<string, string>, string|null, mixed, string}> */
    public static function visitors(): array
    {
        $forwarded = ['x-forwarded-for' => '1.1.1.1, 8.8.4.4'];
        return [
            'a visitor cannot lie about their address' => [$forwarded, '9.9.9.9', null, '9.9.9.9'],
            'a proxy on this machine is believed' => [['x-forwarded-for' => '41.90.1.2'], '127.0.0.1', null, '41.90.1.2'],
            'a known proxy is believed' => [['x-forwarded-for' => '41.90.1.2'], '9.9.9.9', '9.9.9.0/24', '41.90.1.2'],
            'with known proxies the nearest unknown hop counts' => [$forwarded, '9.9.9.9', ['9.9.9.9'], '8.8.4.4'],
            'an unknown proxy is not' => [$forwarded, '9.9.9.8', ['9.9.9.9'], '9.9.9.8'],
            'nobody is trusted when told so' => [$forwarded, '127.0.0.1', 'false', '127.0.0.1'],
            'private addresses in the header are skipped' => [['x-forwarded-for' => '10.0.0.4, 41.90.1.2'], '10.0.0.1', null, '41.90.1.2'],
            'mapped ipv6' => [[], '::ffff:41.90.1.2', null, '41.90.1.2'],
            'nonsense' => [['x-forwarded-for' => '<script>'], '10.0.0.1', null, '10.0.0.1'],
            'nothing at all' => [[], null, null, '0.0.0.0'],
        ];
    }

    /** @param array<string, string> $headers */
    #[DataProvider('visitors')]
    public function testResolve(array $headers, ?string $peer, mixed $trusted, string $expected): void
    {
        self::assertSame($expected, ClientIp::resolve($headers, $peer, $trusted));
    }

    public function testOnlyPublicAddressesCountAsPublic(): void
    {
        foreach (['41.90.1.2', '2a00:1450:4001:81b::200e', '172.32.0.1', '100.128.0.1'] as $ip) {
            self::assertTrue(ClientIp::isPublic($ip), $ip);
        }
        foreach (['10.1.1.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '100.64.0.1', '169.254.1.1', '224.0.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1', '', 'abc'] as $ip) {
            self::assertFalse(ClientIp::isPublic($ip), $ip);
        }
    }
}
