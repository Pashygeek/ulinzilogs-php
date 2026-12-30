<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * Turns a failed request into an answer: what broke, why, where, what to do.
 * Reads the same error_rules.json as the Python and Node packages, and never
 * touches the network.
 */
final class Diagnosis
{
    private const AREAS = [
        'signup' => '~/(?:sign-?up|register|registration|create-account|users/create|verify-email)\b~i',
        'password' => '~/(?:forgot|reset|change)[-_/]?(?:password)?\b|/password\b~i',
        'payment' => '~/(?:[\w-]{0,40}[-_])?(?:pay|payments?|checkout|charge|billing|subscriptions?|invoices?|refunds?|stk-?push|stkpush|mpesa|m-pesa|paystack|stripe|flutterwave|pesapal|paypal|donate|c2b|b2c)\b~i',
        'login' => '~/(?:log-?in|sign-?in|session|sessions|auth|oauth|token|jwt|2fa|otp)\b~i',
        'upload' => '~/(?:uploads?|media|files?|attachments?|avatar)\b~i',
    ];
    private const ID_PART = '~^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,}|[\w-]{22,})$~i';
    private const PLAIN_PART = '~^(?:api|v\d+|rest|public|internal|index|index\.php|list|all|get|fetch|create|new|add|update|edit|delete|remove|search|detail|details)$~i';
    private const DEFAULTS = [
        'field' => 'a field', 'model' => 'the model', 'serializer' => 'the serializer', 'table' => 'a table',
        'column' => 'a column', 'module' => 'a module', 'attribute' => 'a value', 'object' => 'object',
        'name' => 'This function', 'value' => 'empty', 'key' => 'a key', 'host' => 'the host', 'file' => 'a file',
        'user' => 'this user', 'location' => 'request', 'code' => 'no reason given', 'origin' => 'another site',
        'allowed' => 'other origins', 'method' => 'this method', 'header' => 'that header', 'constraint' => 'a link',
        'operator' => '+', 'left' => 'one type', 'right' => 'another', 'argument' => 'an argument',
    ];

    /** @var array<string, mixed>|null */
    private static ?array $book = null;

    /** @return array<string, mixed> */
    private static function book(): array
    {
        return self::$book ??= (array) json_decode((string) file_get_contents(__DIR__ . '/error_rules.json'), true);
    }

    private static function path(string $url): string
    {
        return preg_split('~[?#]~', (string) preg_replace('~^https?://[^/]+~i', '', $url))[0] ?: '/';
    }

    private static function resource(string $url): string
    {
        $parts = array_filter(
            explode('/', self::path($url)),
            static fn (string $part): bool => $part !== '' && !preg_match(self::ID_PART, $part) && !preg_match(self::PLAIN_PART, $part),
        );
        $words = trim((string) preg_replace('/[-_.]+/', ' ', $parts ? end($parts) : ''));
        return $words === '' ? 'This page' : substr(ucfirst($words), 0, 60);
    }

    private static function provider(string $text): ?string
    {
        foreach (self::book()['providers'] ?? [] as [$name, $pattern]) {
            if (@preg_match('~' . str_replace('~', '\~', $pattern) . '~i', $text) === 1) {
                return $name;
            }
        }
        return null;
    }

    private static function area(string $url, string $method, ?string $provider): string
    {
        foreach (self::AREAS as $name => $pattern) {
            if (preg_match($pattern, self::path($url))) {
                return $name;
            }
        }
        if ($provider !== null) {
            return 'payment';
        }
        return match (strtoupper($method)) {
            'DELETE' => 'delete',
            'POST', 'PUT', 'PATCH' => 'save',
            default => 'fetch',
        };
    }

    private static function headline(string $area, string $resource, ?string $provider): string
    {
        return match ($area) {
            'login' => 'Someone could not log in',
            'signup' => 'Someone could not sign up',
            'password' => 'A password change did not work',
            'payment' => $provider === null ? 'A payment did not go through'
                : (preg_match('/^(?:[aeio]|M-|MTN|SSL)/i', $provider) ? 'An' : 'A') . " {$provider} payment did not go through",
            'upload' => 'An upload did not work',
            'delete' => "{$resource} could not be deleted",
            'save' => "{$resource} could not be saved",
            default => "{$resource} could not be fetched",
        };
    }

    /** @param array<string, mixed>|null $cors */
    public static function corsMarker(?array $cors): ?string
    {
        $origin = (string) ($cors['origin'] ?? '');
        if ($origin === '' || $origin === 'null' || preg_match('/\s/', $origin)
            || strcasecmp((string) preg_replace('~^https?://~i', '', $origin), (string) ($cors['host'] ?? '')) === 0) {
            return null;
        }
        $allowed = trim((string) ($cors['allow_origin'] ?? ''));
        if ($allowed === '') {
            return "__cors_missing__ {$origin}";
        }
        if ($allowed === '*') {
            if (!empty($cors['credentials'])) {
                return "__cors_wildcard__ {$origin}";
            }
        } elseif (strcasecmp($allowed, $origin) !== 0) {
            return "__cors_origin__ {$origin} {$allowed}";
        }
        if (!empty($cors['preflight'])) {
            $list = static fn (mixed $value): array => array_values(array_filter(array_map('trim', explode(',', strtolower((string) $value)))));
            $method = strtoupper((string) ($cors['request_method'] ?? ''));
            $methods = $list($cors['allow_methods'] ?? '');
            if ($method !== '' && !in_array($method, ['GET', 'HEAD', 'POST'], true) && !array_intersect([strtolower($method), '*'], $methods)) {
                return "__cors_method__ {$origin} {$method}";
            }
            $headers = $list($cors['allow_headers'] ?? '');
            foreach ($list($cors['request_headers'] ?? '') as $wanted) {
                if (!in_array($wanted, $headers, true) && (!in_array('*', $headers, true) || $wanted === 'authorization')) {
                    return "__cors_header__ {$origin} {$wanted}";
                }
            }
        }
        return null;
    }

    /** @return array{0: array<string, mixed>, 1: array<string, string>}|null */
    private static function find(string $text, bool $payment, ?string $provider = null, bool $asked = false): ?array
    {
        foreach (self::book()['rules'] as $rule) {
            // One gateway's codes mean nothing on another. Strict rules need to know which one it is.
            if ($rule['category'] === 'payment' && (!$payment
                || ($provider !== null && ($rule['provider'] ?? $provider) !== $provider)
                || (!empty($rule['strict']) && $provider === null && !$asked))) {
                continue;
            }
            if (@preg_match('~' . str_replace('~', '\~', $rule['re']) . '~i', $text, $found) !== 1) {
                continue;
            }
            $values = [];
            foreach ($rule['vars'] as $i => $name) {
                if (($found[$i + 1] ?? '') !== '' && !isset($values[$name])) {
                    $values[$name] = substr(trim($found[$i + 1]), 0, 120);
                }
            }
            $values['gateway'] = $provider ?? 'The payment gateway';
            $values['field_note'] = isset($values['field']) ? " ({$values['field']})" : '';
            $values['host_note'] = isset($values['host']) ? " ({$values['host']})" : '';
            return [$rule, $values];
        }
        return null;
    }

    /** @param array<string, string> $values */
    private static function fill(string $template, array $values): string
    {
        return (string) preg_replace_callback(
            '/\{(\w+)\}/',
            static fn (array $found): string => $values[$found[1]] ?? self::DEFAULTS[$found[1]] ?? '',
            $template,
        );
    }

    /**
     * @param array<string, mixed> $seen status, method, url, type, message, answer, frames, handler, cors
     * @return array<string, mixed>
     */
    public static function diagnose(array $seen): array
    {
        $status = (int) ($seen['status'] ?? 0);
        $url = (string) ($seen['url'] ?? '');
        $type = (string) ($seen['type'] ?? '');
        $message = (string) ($seen['message'] ?? '');
        $answer = (string) ($seen['answer'] ?? '');
        $marker = self::corsMarker($seen['cors'] ?? null);
        $evidence = substr(implode(' ', array_filter([$type !== '' ? "{$type}:" : '', $message, $answer])), 0, 12000);
        // A crash inside a gateway's own library names the gateway, whatever the message says.
        preg_match_all('~vendor/([\w.-]+/[\w.-]+)~', str_replace('\\', '/', implode(' ', array_column($seen['frames'] ?? [], 'file'))), $libraries);
        $provider = self::provider($evidence) ?? self::provider(self::path($url)) ?? self::provider('/' . implode('/ /', $libraries[1]) . '/');
        $area = self::area($url, (string) ($seen['method'] ?? 'GET'), $provider);
        $provider = $area === 'payment' ? $provider : null;
        $hit = $marker !== null ? self::find($marker, false) : self::find($evidence, $area === 'payment', $provider);
        if ($hit !== null) {
            [$rule, $values] = $hit;
            $provider = $rule['provider'] ?? $provider;
            $result = self::written($rule, $values) + ['category' => $rule['category']];
        } else {
            $book = self::book()['status'];
            $general = $book[(string) $status] ?? $book[$status >= 500 || $type !== '' ? '500' : '400'];
            $result = [
                'rule' => 'http_' . ($status ?: 500), 'category' => null, 'fix' => $general['fix'],
                'cause' => $type !== '' ? "Unhandled {$type}" : $general['cause'],
                'why' => $type !== ''
                    ? "{$type} was raised and nothing in the code handled it. The message was: " . substr($message !== '' ? $message : 'empty', 0, 300)
                    : $general['why'] . ($answer !== '' && $answer !== 'null' ? ' Your app answered: ' . substr($answer, 0, 300) : ''),
            ];
        }
        $isCors = $result['category'] === 'cors';
        $own = array_values(array_filter($seen['frames'] ?? [], static fn (array $frame): bool => $frame['in_app'] ?? true));
        return $result + [
            'title' => $isCors ? 'Browsers are blocking calls to ' . self::resource($url) : self::headline($area, self::resource($url), $provider),
            'area' => $isCors ? 'cors' : $area,
            'where' => $own ? end($own) : ($seen['handler'] ?? null),
        ];
    }

    /**
     * @param array<string, mixed> $rule
     * @param array<string, string> $values
     * @return array<string, mixed>
     */
    private static function written(array $rule, array $values): array
    {
        return [
            'rule' => $rule['id'], 'cause' => self::fill($rule['cause'], $values), 'why' => self::fill($rule['why'], $values),
            'fix' => array_map(static fn (string $step): string => self::fill($step, $values), $rule['fix']),
        ];
    }

    /**
     * Looks up a status code or a pasted error message.
     *
     * @return array<string, mixed>|null
     */
    public static function explain(string $query): ?array
    {
        $text = trim($query);
        if (preg_match('/^[1-5]\d\d$/', $text)) {
            $known = self::book()['status'][$text] ?? null;
            return $known ? $known + ['rule' => "http_{$text}"] : null;
        }
        $hit = self::find($text, true, self::provider($text), true);
        return $hit ? self::written(...$hit) : null;
    }

    /** @param array<string, mixed> $result */
    public static function format(array $result, ?int $status = null): string
    {
        $lines = [
            '[UlinziLogs] ' . ($result['title'] ?? 'Error') . ($status ? " ({$status})" : ''),
            "  Cause  {$result['cause']}", "  Why    {$result['why']}",
        ];
        $where = $result['where'] ?? null;
        if (!empty($where['file'])) {
            $lines[] = "  Where  {$where['file']}" . (!empty($where['line']) ? ":{$where['line']}" : '') . (!empty($where['function']) ? " in {$where['function']}" : '');
            if (!empty($where['code'])) {
                $lines[] = "         > {$where['code']}";
            }
        }
        foreach ($result['fix'] ?? [] as $i => $step) {
            $lines[] = ($i === 0 ? '  Fix    ' : '         ') . $step;
        }
        return implode("\n", $lines);
    }
}
