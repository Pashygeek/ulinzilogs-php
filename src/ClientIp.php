<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * Finds the visitor's address without believing anything the public internet
 * says about itself. Forwarding headers only count when a proxy sent them.
 */
final class ClientIp
{
    private const HEADERS = ['cf-connecting-ip', 'true-client-ip', 'x-real-ip', 'x-client-ip', 'x-cluster-client-ip', 'x-forwarded-for'];

    // Private, loopback, link-local, carrier, test, multicast and reserved.
    private const NOT_PUBLIC = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
        '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
        '::/127', 'fc00::/7', 'fe00::/8', 'ff00::/8', '2001:db8::/32',
    ];

    public static function normalize(?string $raw): string
    {
        $text = trim((string) $raw, " \t\r\n\"'");
        if (stripos($text, 'for=') === 0) {
            $text = trim(substr($text, 4), "\"' ");
        }
        if (preg_match('/^\[([^\]]+)\]/', $text, $found)) {
            $text = $found[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $text, $found)) {
            $text = $found[1];
        }
        $packed = @inet_pton(explode('%', $text)[0]);
        if ($packed === false) {
            return '';
        }
        // ::ffff:1.2.3.4 is just 1.2.3.4
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        return (string) inet_ntop($packed);
    }

    public static function inRange(string $ip, string $range): bool
    {
        [$network, $bits] = explode('/', trim($range), 2) + [1 => null];
        $a = @inet_pton($ip);
        $b = @inet_pton($network);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $size = strlen($a) * 8;
        if ($bits !== null && (!ctype_digit($bits) || (int) $bits > $size)) {
            return false;
        }
        $bits = $bits === null ? $size : (int) $bits;
        $bytes = intdiv($bits, 8);
        if (strncmp($a, $b, $bytes) !== 0) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
    }

    /** @param list<string> $ranges */
    private static function inAny(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if (self::inRange($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    /** Only public addresses can ever be blocked, so a proxy never takes the site down. */
    public static function isPublic(string $ip): bool
    {
        $ip = self::normalize($ip);
        return $ip !== '' && !self::inAny($ip, self::NOT_PUBLIC);
    }

    /**
     * @param array<string, string> $headers lowercase names
     * @param mixed $trusted null for automatic, true or "*" for everyone, false for
     *                       nobody, or a list (or comma separated string) of addresses and ranges
     */
    public static function resolve(array $headers, ?string $peerAddress, mixed $trusted = null): string
    {
        $peer = self::normalize($peerAddress);
        if ($trusted === '' || $trusted === []) {
            $trusted = null;
        }
        if (is_string($trusted) && $trusted !== '*') {
            $trusted = match (strtolower($trusted)) {
                'true' => true,
                'false' => false,
                default => array_values(array_filter(array_map('trim', explode(',', $trusted)))),
            };
        }
        $everyone = $trusted === true || $trusted === '*';
        $believe = match (true) {
            $everyone => true,
            is_array($trusted) => $peer !== '' && self::inAny($peer, $trusted),
            // Automatic: only a proxy on the same machine or network may speak for a visitor.
            $trusted === null => $peer === '' || !self::isPublic($peer),
            default => false,
        };
        if ($believe) {
            foreach (self::HEADERS as $name) {
                $found = array_values(array_filter(array_map([self::class, 'normalize'], explode(',', $headers[$name] ?? ''))));
                if (is_array($trusted)) {
                    // Nearest hop first, stepping over the proxies we know.
                    $found = array_filter(array_reverse($found), fn (string $ip): bool => !self::inAny($ip, $trusted));
                }
                foreach ($found as $ip) {
                    if (self::isPublic($ip)) {
                        return $ip;
                    }
                }
            }
        }
        return $peer !== '' ? $peer : '0.0.0.0';
    }
}
