<?php

declare(strict_types=1);

namespace UlinziLogs;

use Throwable;

/**
 * For plain PHP. Put this at the top of index.php, after the autoloader:
 *
 *     \UlinziLogs\Ulinzi::watch();
 *
 * It reads ULINZI_API_KEY from the environment. You can also pass it in.
 */
final class Ulinzi
{
    private const KEEP = 16384;

    private static ?Agent $agent = null;
    /** @var array<string, mixed> */
    private static array $request = [];
    /** @var array<string, string> */
    private static array $headers = [];
    private static float $started = 0.0;
    private static ?int $pulse = null;
    private static ?Throwable $caught = null;
    private static string $answer = '';
    private static ?string $spare = null;

    /**
     * @param array{api_key?: string|false|null, app_name?: string, ingest_url?: string, trusted_proxies?: mixed,
     *     timeout?: float, storage_path?: string, send_source?: bool, send_logs?: bool, explain?: bool, root?: string,
     *     release?: string, environment?: string} $options
     */
    public static function watch(array $options = []): void
    {
        if (self::$agent !== null || PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
            return;
        }
        try {
            self::$started = (float) ($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true));
            $agent = new Agent($options + [
                'api_key' => self::env('ULINZI_API_KEY'), 'app_name' => self::env('ULINZI_APP_NAME'),
                'ingest_url' => self::env('ULINZI_INGEST_URL'), 'trusted_proxies' => self::env('ULINZI_TRUSTED_PROXIES'),
                'explain' => self::env('ULINZI_EXPLAIN') ?? PHP_SAPI === 'cli-server',
                'send_source' => self::env('ULINZI_SEND_SOURCE') ?? true, 'send_logs' => self::env('ULINZI_SEND_LOGS'), 'timeout' => self::env('ULINZI_TIMEOUT'),
                'root' => self::root(), 'release' => self::env('ULINZI_RELEASE'),
                'environment' => self::env('ULINZI_ENVIRONMENT') ?? self::env('APP_ENV'),
            ]);
            if (!$agent->enabled()) {
                return;
            }
            self::$agent = $agent;
            self::$headers = self::readHeaders();
            self::$request = self::readRequest($agent);
            [$refusal, self::$pulse, $how] = $agent->check(self::$request, self::$headers) + [2 => null];
        } catch (Throwable) {
            self::$agent = null;
            return;
        }
        if ($refusal !== null) {
            http_response_code($how['status'] ?? 403);
            header('Content-Type: application/json');
            foreach ($how['headers'] ?? [] as $name => $value) {
                header("{$name}: {$value}");
            }
            echo json_encode(['detail' => $refusal] + (isset($how['code']) ? ['code' => $how['code']] : []));
            self::release();
            $agent->refused(self::$pulse);
            exit;
        }

        self::$spare = str_repeat(' ', 524288); // so there is room to report running out of memory
        $previous = set_exception_handler(null);
        set_exception_handler(static function (Throwable $error) use ($previous): void {
            self::$caught = $error;
            if ($previous !== null) {
                $previous($error);
                return;
            }
            throw $error; // PHP logs it and answers 500, as it would without us
        });
        // Watches what goes out without holding any of it back.
        ob_start(static function (string $piece): string {
            if (http_response_code() >= 400 && strlen(self::$answer) <= self::KEEP) {
                self::$answer .= substr($piece, 0, self::KEEP + 1);
            }
            return $piece;
        }, 1);
        // Registered twice so that it runs after your own shutdown functions.
        register_shutdown_function(static function (): void {
            self::$spare = null;
            $fatal = error_get_last();
            register_shutdown_function(static fn () => self::end($fatal));
        });
    }

    /** Remember something about this request. It is only sent if the request fails. */
    public static function note(string $text): void
    {
        Steps::add('note', $text);
    }

    /** Call this from your own error handler, if you have one, so the reason is reported too. */
    public static function report(Throwable $error): void
    {
        self::$caught = $error;
    }

    /** @param array{type: int, message: string, file: string, line: int}|null $fatal */
    private static function end(?array $fatal): void
    {
        $agent = self::$agent;
        if ($agent === null) {
            return;
        }
        try {
            $error = self::$caught !== null ? $agent->errors->fromException(self::$caught) : $agent->errors->fromFatal($fatal ?? error_get_last());
            $status = http_response_code() ?: 200;
            // With display_errors on, PHP shows the crash and still says 200.
            if ($error !== null && $status < 400) {
                $status = 500;
            }
            $script = (string) ($_SERVER['SCRIPT_FILENAME'] ?? '');
            $sent = [];
            foreach (headers_list() as $line) {
                [$name, $value] = explode(':', $line, 2) + [1 => ''];
                $sent[strtolower($name)] = trim($value);
            }
            self::release();
            $agent->finish(self::$request, [
                'status' => $status, 'started' => self::$started, 'pulse' => self::$pulse, 'error' => $error,
                'handler' => $status >= 400 && $script !== '' ? $agent->errors->frame($script, null, null) : null,
                'body' => self::$answer,
                'cors' => Agent::cors((string) self::$request['method'], self::$headers, static fn (string $name): ?string => $sent[$name] ?? null),
            ]);
        } catch (Throwable) {
            // Reporting must never disturb the site.
        }
    }

    /** Lets the visitor go before we talk to our server. */
    private static function release(): void
    {
        ignore_user_abort(true);
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close(); // or their next page would wait for this one
        }
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        } else {
            while (ob_get_level() > 0 && @ob_end_flush()) {
                continue;
            }
            flush();
        }
    }

    private static function env(string $name): ?string
    {
        $value = $_ENV[$name] ?? $_SERVER[$name] ?? getenv($name);
        return is_string($value) && $value !== '' ? $value : null;
    }

    private static function root(): string
    {
        if (class_exists(\Composer\InstalledVersions::class)) {
            $path = realpath((string) (\Composer\InstalledVersions::getRootPackage()['install_path'] ?? ''));
            if ($path !== false) {
                return $path;
            }
        }
        return dirname((string) ($_SERVER['SCRIPT_FILENAME'] ?? getcwd()));
    }

    /** @return array<string, string> */
    private static function readHeaders(): array
    {
        $headers = [];
        foreach ($_SERVER as $name => $value) {
            if (is_string($value) && str_starts_with((string) $name, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($name, 5)))] = $value;
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $name => $header) {
            if (!empty($_SERVER[$name])) {
                $headers[$header] = (string) $_SERVER[$name];
            }
        }
        return $headers;
    }

    /** @return list<mixed> */
    private static function flat(mixed $value): array
    {
        $all = [];
        $value = (array) $value;
        array_walk_recursive($value, static function (mixed $item) use (&$all): void {
            $all[] = $item;
        });
        return $all;
    }

    /** @return array<string, mixed> */
    private static function readRequest(Agent $agent): array
    {
        $https = !in_array(strtolower((string) ($_SERVER['HTTPS'] ?? '')), ['', 'off'], true);
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $host = self::$headers['host'] ?? (string) ($_SERVER['SERVER_NAME'] ?? 'localhost');
        $uploads = [];
        foreach ($_FILES as $field) {
            // photos[] arrives as lists of paths, names and types.
            $paths = self::flat($field['tmp_name'] ?? []);
            $names = self::flat($field['name'] ?? []);
            $types = self::flat($field['type'] ?? []);
            foreach ($paths as $i => $path) {
                if (is_string($path) && $path !== '' && is_uploaded_file($path)) {
                    $uploads[] = ['path' => $path, 'name' => (string) ($names[$i] ?? ''), 'type' => (string) ($types[$i] ?? '')];
                }
            }
        }
        [$body, $prefix] = Agent::body(
            self::$headers['content-type'] ?? '',
            $_POST ?: null,
            static fn (int $limit): string => (string) @file_get_contents('php://input', false, null, 0, $limit),
            $uploads,
        );
        return $agent->describe(
            (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            preg_match('~^https?://~i', $uri) ? $uri : ($https ? 'https' : 'http') . "://{$host}{$uri}",
            self::$headers, $_SERVER['REMOTE_ADDR'] ?? null, $body, $prefix,
        );
    }
}
