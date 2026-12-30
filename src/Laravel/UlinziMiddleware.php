<?php

declare(strict_types=1);

namespace UlinziLogs\Laravel;

use Closure;
use Illuminate\Http\Request;
use ReflectionFunction;
use ReflectionMethod;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Response;
use Throwable;
use UlinziLogs\Agent;

final class UlinziMiddleware
{
    // Kept on the request itself, because one worker can serve many of them.
    private const SEEN = '_ulinzilogs';

    private static ?Request $current = null;
    private static ?string $spare = null;
    private static bool $listening = false;

    public function __construct(private Agent $agent)
    {
    }

    public function handle(Request $request, Closure $next): mixed
    {
        $refusal = $pulse = $how = null;
        try {
            $seen = $this->describe($request);
            [$refusal, $pulse, $how] = $this->agent->check($seen, self::headers($request)) + [2 => null];
            $request->attributes->set(self::SEEN, ['request' => $seen, 'refused' => $refusal !== null, 'pulse' => $pulse, 'started' => microtime(true)]);
            $this->listenForFatalErrors($request);
        } catch (Throwable) {
            // Whatever went wrong here, the site carries on.
        }
        return $refusal !== null ? response()->json(
            ['detail' => $refusal] + (isset($how['code']) ? ['code' => $how['code']] : []),
            $how['status'] ?? 403,
            $how['headers'] ?? [],
        ) : $next($request);
    }

    /** Laravel calls this once the visitor has their answer. */
    public function terminate(Request $request, Response $response): void
    {
        $seen = $request->attributes->get(self::SEEN);
        if (!is_array($seen)) {
            return;
        }
        $request->attributes->remove(self::SEEN);
        self::$current = null;
        if ($seen['refused']) {
            $this->agent->refused($seen['pulse']);
            return;
        }
        try {
            $status = $response->getStatusCode();
            $exception = $response->exception ?? null;
            $this->agent->finish($seen['request'], [
                'status' => $status, 'started' => $seen['started'], 'pulse' => $seen['pulse'],
                // A 404 or a failed form is an exception in Laravel too, but not a crash.
                'error' => $status >= 500 && $exception instanceof Throwable ? $this->agent->errors->fromException($exception) : null,
                'handler' => $status >= 400 ? $this->handler($request) : null,
                'body' => $status >= 400 ? ($response->getContent() ?: null) : null,
                'cors' => Agent::cors($request->method(), self::headers($request), static fn (string $name): ?string => $response->headers->get($name)),
            ]);
        } catch (Throwable) {
            // Reporting must never disturb the site.
        }
    }

    /** Running out of memory or time ends PHP on the spot, and terminate() never runs. */
    private function listenForFatalErrors(Request $request): void
    {
        self::$current = $request;
        if (self::$listening) {
            return;
        }
        self::$listening = true;
        self::$spare = str_repeat(' ', 524288);
        register_shutdown_function(function (): void {
            self::$spare = null;
            $seen = self::$current?->attributes->get(self::SEEN);
            $error = $this->agent->errors->fromFatal(error_get_last());
            if (!is_array($seen) || $seen['refused'] || $error === null) {
                return;
            }
            // Laravel has shown its error page by now, so let the visitor go.
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }
            $this->agent->finish($seen['request'], ['status' => 500, 'started' => $seen['started'], 'pulse' => $seen['pulse'], 'error' => $error]);
        });
    }

    /** @return array<string, string> */
    private static function headers(Request $request): array
    {
        return array_map(static fn (array $values): string => implode(', ', $values), $request->headers->all());
    }

    /** @return array<string, mixed> */
    private function describe(Request $request): array
    {
        $headers = self::headers($request);
        $uploads = [];
        $files = $request->files->all();
        array_walk_recursive($files, static function (mixed $file) use (&$uploads): void {
            if ($file instanceof UploadedFile && $file->isValid()) {
                $uploads[] = ['path' => $file->getPathname(), 'name' => $file->getClientOriginalName(), 'type' => $file->getClientMimeType()];
            }
        });
        $isJson = str_contains(strtolower($headers['content-type'] ?? ''), 'json');
        [$body, $prefix] = Agent::body(
            $headers['content-type'] ?? '',
            $isJson ? null : ($request->request->all() ?: null),
            static function (int $limit) use ($request): string {
                $stream = $request->getContent(true);
                return is_resource($stream) ? (string) stream_get_contents($stream, $limit) : '';
            },
            $uploads,
        );
        return $this->agent->describe(
            $request->getRealMethod(),
            $request->getScheme() . '://' . ($headers['host'] ?? 'localhost') . $request->getRequestUri(),
            $headers, $request->server->get('REMOTE_ADDR'), $body, $prefix,
        );
    }

    /**
     * The controller method that answered.
     *
     * @return array<string, mixed>|null
     */
    private function handler(Request $request): ?array
    {
        try {
            $uses = $request->route()?->getAction('uses');
            if ($uses instanceof Closure) {
                $code = new ReflectionFunction($uses);
                $name = 'closure';
            } elseif (is_string($uses) && str_contains($uses, '@')) {
                [$class, $method] = explode('@', $uses, 2);
                $code = new ReflectionMethod($class, $method);
                $name = class_basename($class) . '::' . $method;
            } else {
                return null;
            }
            $file = $code->getFileName();
            return $file === false ? null : $this->agent->errors->frame($file, $code->getStartLine() ?: null, $name);
        } catch (Throwable) {
            return null;
        }
    }
}
