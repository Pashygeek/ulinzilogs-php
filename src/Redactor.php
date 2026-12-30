<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * Removes secrets before anything leaves the server. Everything here is
 * bounded, so a huge or deeply nested body cannot use up memory or time.
 */
final class Redactor
{
    public const REDACTED = '[REDACTED]';
    public const TRUNCATED = '[TRUNCATED]';
    public const MAX_BODY = 65536;

    private const MAX_DEPTH = 8;
    private const MAX_ITEMS = 100;
    private const MAX_NODES = 2000;
    private const MAX_STRING = 4000;
    private const MAX_URL = 2048;
    private const MAX_HEADERS = 60;
    private const MAX_HEADER_VALUE = 1024;

    // Matched word by word, so new_password, accessToken and X-Api-Key are
    // caught while monkey and keyboard are not.
    private const SENSITIVE_WORDS = [
        'password', 'passwd', 'passphrase', 'pwd', 'secret', 'secrets', 'token', 'tokens', 'jwt',
        'key', 'keys', 'apikey', 'credential', 'credentials', 'authorization', 'auth', 'cookie',
        'cookies', 'session', 'sessionid', 'signature', 'cvv', 'cvc', 'card', 'ssn', 'otp', 'pin',
    ];

    private const SENSITIVE_HEADERS = '/authorization|auth|cookie|token|secret|key|session|credential|password|passwd|pw|signature/';

    private const SAFE_HEADERS = [
        'accept', 'accept-charset', 'accept-encoding', 'accept-language', 'access-control-request-method',
        'access-control-request-headers', 'cache-control', 'content-encoding', 'content-language',
        'content-length', 'content-type', 'connection', 'date', 'etag', 'expect', 'forwarded', 'host',
        'if-match', 'if-modified-since', 'if-none-match', 'origin', 'pragma', 'range', 'referer', 'server',
        'te', 'trailer', 'transfer-encoding', 'upgrade', 'user-agent', 'via', 'x-forwarded-for',
        'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'x-request-id', 'cf-connecting-ip',
        'true-client-ip', 'x-client-ip', 'x-cluster-client-ip',
    ];

    public static function isSensitiveKey(string $key): bool
    {
        $spaced = (string) preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', '_', substr($key, 0, 400));
        $words = preg_split('/[^a-z0-9]+/', strtolower($spaced), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return array_intersect($words, self::SENSITIVE_WORDS) !== [];
    }

    public static function looksLikeSecret(string $value): bool
    {
        if ($value === '' || strlen($value) > 4096) {
            return false;
        }
        return preg_match('/^eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*$/', $value) === 1
            || preg_match('/^(bearer|basic|token|digest)\s+\S+$/i', $value) === 1
            || preg_match('/^\d(?:[ -]?\d){12,18}$/', $value) === 1;
    }

    public static function data(mixed $data): mixed
    {
        $nodes = 0;
        return self::walk($data, 0, $nodes);
    }

    private static function walk(mixed $data, int $depth, int &$nodes): mixed
    {
        if ($depth > self::MAX_DEPTH || ++$nodes > self::MAX_NODES) {
            return self::TRUNCATED;
        }
        if (is_object($data)) {
            $data = get_object_vars($data);
        }
        if (is_array($data)) {
            $list = array_is_list($data);
            $clean = [];
            foreach ($data as $key => $value) {
                if (count($clean) >= self::MAX_ITEMS) {
                    $list ? $clean[] = self::TRUNCATED : $clean['_truncated'] = true;
                    break;
                }
                if ($list) {
                    $clean[] = self::walk($value, $depth + 1, $nodes);
                    continue;
                }
                $name = substr((string) $key, 0, 200);
                $clean[$name] = self::isSensitiveKey($name) ? self::REDACTED : self::walk($value, $depth + 1, $nodes);
            }
            return $clean;
        }
        if (is_string($data)) {
            if (strlen($data) > self::MAX_STRING) {
                return substr($data, 0, self::MAX_STRING) . '...' . self::TRUNCATED;
            }
            return self::looksLikeSecret($data) ? self::REDACTED : $data;
        }
        return is_scalar($data) || $data === null ? $data : self::TRUNCATED;
    }

    /** Hides secret query values and leaves the rest of the URL exactly as it was sent. */
    public static function url(string $url): string
    {
        $url = substr($url, 0, self::MAX_URL);
        $url = (string) preg_replace('~^([a-z][a-z0-9+.-]*://[^/?#:@]*):[^/?#@]*@~i', '$1:' . rawurlencode(self::REDACTED) . '@', $url);
        [$url] = explode('#', $url, 2);
        $parts = explode('?', $url, 2);
        if (!isset($parts[1])) {
            return $url;
        }
        $pairs = explode('&', $parts[1]);
        foreach ($pairs as $i => $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];
            if ($value !== '' && (self::isSensitiveKey(urldecode($name)) || self::looksLikeSecret(urldecode($value)))) {
                $pairs[$i] = $name . '=' . rawurlencode(self::REDACTED);
            }
        }
        return substr($parts[0] . '?' . implode('&', $pairs), 0, self::MAX_URL);
    }

    /**
     * Headers that may hold a secret are dropped, name and all.
     *
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    public static function headers(array $headers): array
    {
        $clean = [];
        foreach (array_slice($headers, 0, self::MAX_HEADERS, true) as $name => $value) {
            $lower = strtolower(trim((string) $name));
            if ($lower === 'referer' || $lower === 'referrer') {
                $clean[$lower] = self::url($value);
                continue;
            }
            if (!in_array($lower, self::SAFE_HEADERS, true) && preg_match(self::SENSITIVE_HEADERS, $lower)) {
                continue;
            }
            $clean[substr($lower, 0, 128)] = substr($value, 0, self::MAX_HEADER_VALUE);
        }
        return $clean;
    }

    /** A JSON or plain text body, ready to report. */
    public static function text(string $body, string $contentType): mixed
    {
        if ($body === '') {
            return null;
        }
        if (str_contains($contentType, 'json')) {
            $parsed = json_decode($body, true, 64);
            if (json_last_error() === JSON_ERROR_NONE) {
                return self::data($parsed);
            }
        }
        // Broken JSON is still reported, so it cannot be used to hide a payload.
        return self::data(substr($body, 0, 8192));
    }
}
