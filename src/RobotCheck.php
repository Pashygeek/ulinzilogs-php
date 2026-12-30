<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * The "not a robot" check for login and signup pages. It is switched on in the
 * dashboard, which also says which paths it guards. The box on the page leaves
 * an answer in the form, in a cookie, or in a header.
 */
final class RobotCheck
{
    private const ANSWER = '~uc1\.\d{10}\.\d\d\.[0-9a-f]{32}\.[0-9a-f]{32}\.[01]\.\d{1,12}~';

    /** One spelling per page, so /LOGIN/ or //login cannot walk around the check. */
    public static function cleanPath(string $path): string
    {
        $path = strtolower(trim((string) preg_split('/[?#;]/', rawurldecode($path), 2)[0]));
        $path = (string) preg_replace(['~/+~', '~^/index\.php(?=/|$)~'], ['/', ''], '/' . $path);
        return rtrim($path, '/') ?: '/';
    }

    /** @param list<string> $paths */
    public static function guards(array $paths, string $method, string $url): bool
    {
        return $paths !== [] && in_array(strtoupper($method), ['POST', 'PUT', 'PATCH'], true)
            && in_array(self::cleanPath((string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/?#]*~i', '', $url)), $paths, true);
    }

    /**
     * Newest first: a header or field was put there for this very request.
     *
     * @param array<string, string> $headers lowercase names
     * @return list<string>
     */
    public static function answers(array $headers, mixed $body): array
    {
        $cookie = preg_match('~(?:^|;\s*)ulinzi_check=([^;]+)~', $headers['cookie'] ?? '', $match) ? $match[1] : '';
        $text = is_string($body) ? $body : (string) json_encode($body, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        preg_match_all(self::ANSWER, ($headers['x-ulinzi-check'] ?? '') . "\n" . $text . "\n" . $cookie, $found);
        return array_slice(array_values(array_unique($found[0])), 0, 3);
    }
}
