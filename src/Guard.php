<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * Rules set in the dashboard and enforced here: request limits, unwanted
 * robots and signup emails. Counting happens in small files, because PHP
 * forgets everything between requests. Requests from private addresses are
 * never refused: behind a proxy that is not trusted, everyone would share one.
 */
final class Guard
{
    private const ALWAYS_OPEN = ['/robots.txt', '/.well-known/*', '/favicon.ico'];
    private const EMAIL = '/^[^@\s]{1,64}@([^@\s]{1,253})$/D';

    /** @param array<string, mixed> $rules as they came from UlinziLogs */
    public function __construct(private array $rules, private Store $store)
    {
    }

    public static function matches(string $rule, string $path): bool
    {
        if (str_ends_with($rule, '/*')) {
            return $path === (substr($rule, 0, -2) ?: '/') || str_starts_with($path, substr($rule, 0, -1));
        }
        return str_ends_with($rule, '*') ? str_starts_with($path, substr($rule, 0, -1)) : $path === $rule;
    }

    private static function path(string $url): string
    {
        return RobotCheck::cleanPath((string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/?#]*~i', '', $url));
    }

    /** @return list<string> */
    private function strings(string $name): array
    {
        $value = $this->rules[$name] ?? [];
        return is_array($value) ? array_values(array_filter($value, static fn (mixed $item): bool => is_string($item) && $item !== '')) : [];
    }

    /** @return array{status: int, detail: string, code: string, headers: array<string, string>}|null */
    public function refuse(string $method, string $url, string $ip, string $agent): ?array
    {
        $limits = is_array($this->rules['limits'] ?? null) ? $this->rules['limits'] : [];
        $robots = $this->strings('robots');
        $nameless = ($this->rules['nameless'] ?? false) === true;
        if ((!$limits && !$robots && !$nameless) || strtoupper($method) === 'OPTIONS' || !ClientIp::isPublic($ip)) {
            return null;
        }
        foreach ($this->strings('allowed') as $range) {
            if (ClientIp::inRange($ip, $range)) {
                return null;
            }
        }
        $path = self::path($url);
        $welcome = array_filter([...self::ALWAYS_OPEN, ...$this->strings('open')], static fn (string $rule): bool => self::matches($rule, $path));
        if (($robots || $nameless) && !$welcome) {
            $agent = strtolower(trim($agent));
            $unwanted = $nameless && ($agent === '' || $agent === 'unknown');
            foreach ($robots as $piece) {
                $unwanted = $unwanted || str_contains($agent, $piece);
            }
            if ($unwanted) {
                $this->count('robots');
                return ['status' => 403, 'detail' => 'Automated visitors are not allowed here.', 'code' => 'robot', 'headers' => []];
            }
        }
        $wait = 0;
        foreach ($limits as $limit) {
            if (is_array($limit) && is_string($limit['id'] ?? null) && is_string($limit['path'] ?? null) && ($limit['max'] ?? 0) > 0
                && ($limit['seconds'] ?? 0) > 0 && self::matches($limit['path'], $path)) {
                $wait = max($wait, $this->over($limit['id'], self::who($ip), (int) $limit['max'], (int) $limit['seconds']));
            }
        }
        return $wait === 0 ? null : ['status' => 429, 'detail' => 'Too many requests. Wait a moment and try again.', 'code' => 'rate_limit',
            'headers' => ['Retry-After' => (string) $wait]];
    }

    /** One person can use a whole /64 of IPv6 addresses. */
    private static function who(string $ip): string
    {
        $packed = (string) inet_pton(ClientIp::normalize($ip));
        return bin2hex(strlen($packed) === 16 ? substr($packed, 0, 8) : $packed);
    }

    /** Seconds until they may come back, or 0 while there is room. */
    private function over(string $id, string $who, int $most, int $seconds): int
    {
        $wait = 0;
        // Spread over many files, so visitors rarely wait for each other's lock.
        $this->store->update('window-' . substr(md5($who), 0, 2), static function (array $now) use ($id, $who, $most, $seconds, &$wait): array {
            $time = time();
            $now = array_filter($now, static fn (mixed $window): bool => is_array($window) && ($window[0] ?? 0) > $time);
            $key = "{$id} {$who}";
            $now[$key] ??= [$time + $seconds, 0];
            $now[$key][1]++;
            if ($now[$key][1] > $most) {
                $wait = $now[$key][0] - $time;
            }
            return count($now) > 2000 ? array_slice($now, -2000, null, true) : $now;
        });
        if ($wait > 0) {
            $this->count('limits', $id);
        }
        return $wait;
    }

    private function count(string $kind, ?string $id = null): void
    {
        $this->store->update('counts', static function (array $now) use ($kind, $id): array {
            if ($id === null) {
                $now[$kind] = ($now[$kind] ?? 0) + 1;
            } else {
                $now[$kind][$id] = ($now[$kind][$id] ?? 0) + 1;
            }
            return $now;
        });
    }

    /** The part after the @ of the address somebody signs up with. */
    public static function emailDomain(mixed $body): ?string
    {
        if (is_string($body)) {
            $body = json_decode($body, true, 16);
        }
        $found = [];
        foreach (is_array($body) ? [$body, ...array_values($body)] : [] as $source) {
            foreach (is_array($source) ? $source : [] as $key => $value) {
                $value = is_array($value) ? ($value[0] ?? null) : $value;
                if (is_string($value) && str_contains(strtolower((string) $key), 'mail') && preg_match(self::EMAIL, trim($value), $match)) {
                    $found[strtolower((string) $key)] ??= $match[1];
                }
            }
        }
        return $found['email'] ?? (reset($found) ?: null);
    }

    /** @return array{status: int, detail: string, code: string, headers: array<string, string>}|null */
    public function refuseEmail(Client $client, string $method, string $url, mixed $body): ?array
    {
        $paths = $this->strings('emails');
        if (!$paths || !in_array(strtoupper($method), ['POST', 'PUT', 'PATCH'], true) || !in_array(self::path($url), $paths, true)) {
            return null;
        }
        $domain = self::emailDomain($body);
        $verdict = $domain === null ? null : $client->email($domain);
        return ($verdict['ok'] ?? true) === false
            ? ['status' => 422, 'detail' => (string) ($verdict['message'] ?? 'Please use another email address.'), 'code' => 'email_check', 'headers' => []]
            : null;
    }
}
