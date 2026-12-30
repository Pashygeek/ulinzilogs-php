<?php

declare(strict_types=1);

namespace UlinziLogs;

use Throwable;

/**
 * What the app wrote down while it handled a request. When a request fails,
 * the last twenty lines go along with the error. In Laravel your own log lines
 * are picked up by themselves. Nothing is sent for requests that end well.
 */
final class Steps
{
    private const MAX = 20;
    private const HIDE = [
        '/([\w-]*(?:passw(?:or)?d|pwd|secret|token|api[_-]?key|authorization|cookie|session|otp|cvv|cvc|card)[\w-]*["\']?\s*(?:[:=]|\bis\b)\s*["\']?)(?:(?:bearer|basic)\s+)?[^\s"\',;&}]+/i' => '$1[hidden]',
        '/\b(?=[\w+=-]*\d)[A-Za-z0-9_+=-]{24,}(?:\.[\w-]+)*/' => '[hidden]',
        '/[\w.+-]+@[\w-]+\.[\w.-]+/' => '[email]',
        '/\+?\b\d(?:[ -]?\d){9,18}\b/' => '[number]',
    ];
    private const RELEASE_VARS = ['ULINZI_RELEASE', 'RAILWAY_GIT_COMMIT_SHA', 'RENDER_GIT_COMMIT', 'HEROKU_SLUG_COMMIT', 'SOURCE_VERSION', 'GIT_COMMIT', 'COMMIT_SHA'];

    /** @var list<array{0: float, 1: string, 2: string}> */
    private static array $steps = [];
    private static bool $wanted = true;

    /** ULINZI_SEND_LOGS=false keeps log lines and notes on your server. */
    public static function want(mixed $given): void
    {
        self::$wanted = filter_var($given ?? true, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? true;
        self::$steps = [];
    }

    public static function begin(): void
    {
        self::$steps = [];
    }

    public static function add(string $level, mixed $text): void
    {
        if (!self::$wanted) {
            return;
        }
        try {
            self::$steps[] = [microtime(true), substr($level, 0, 12), substr((string) $text, 0, 1000)];
            if (count(self::$steps) > self::MAX) {
                array_shift(self::$steps);
            }
        } catch (Throwable) {
            // A note is never worth an error.
        }
    }

    /** Log lines hold customers' data more often than people think. */
    public static function hide(string $text): string
    {
        return substr((string) preg_replace(array_keys(self::HIDE), array_values(self::HIDE), $text), 0, 300);
    }

    /** @return list<array{ms: int, level: string, text: string}> ms is how long before the end it happened */
    public static function taken(): array
    {
        $end = microtime(true);
        return array_map(static fn (array $step): array => ['ms' => (int) (($end - $step[0]) * 1000), 'level' => $step[1], 'text' => self::hide($step[2])], self::$steps);
    }

    /** The version that is running: yours, or the commit your host tells the app about. */
    public static function release(mixed $given): ?string
    {
        $value = trim((string) $given);
        foreach (self::RELEASE_VARS as $name) {
            $value = $value !== '' ? $value : trim((string) ($_ENV[$name] ?? $_SERVER[$name] ?? (getenv($name) ?: '')));
        }
        return $value === '' ? null : (preg_match('/^[0-9a-f]{40}$/D', $value) ? substr($value, 0, 12) : substr($value, 0, 80));
    }
}
