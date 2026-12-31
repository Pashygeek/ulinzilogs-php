<?php

declare(strict_types=1);

namespace UlinziLogs;

use Throwable;

/**
 * The part shared by Laravel and plain PHP. It describes a request, asks
 * whether to let it in when blocking is on, and reports how it ended.
 * Nothing in here may ever throw into the site it protects.
 */
final class Agent
{
    public const REFUSED = 'Request blocked by UlinziLogs security middleware.';

    public readonly Errors $errors;
    private Client $client;
    private Blocklist $blocklist;
    private Store $store;
    private mixed $trustedProxies;
    private bool $explain;
    private string $apiKey;
    private ?string $release;
    private ?string $environment;

    /** @param array<string, mixed> $config */
    public function __construct(array $config)
    {
        $this->apiKey = trim((string) ($config['api_key'] ?? ''));
        Steps::want($config['send_logs'] ?? null);
        $this->release = Steps::release($config['release'] ?? null);
        $this->environment = substr((string) ($config['environment'] ?? ''), 0, 40) ?: null;
        $this->store = new Store($config['storage_path'] ?? null, $this->apiKey);
        $this->client = new Client(
            $this->apiKey,
            (string) ($config['app_name'] ?? '') ?: 'PHP App',
            $config['ingest_url'] ?? null,
            max(0.1, min(10.0, (float) ($config['timeout'] ?? 2) ?: 2.0)),
            $this->store,
        );
        $this->blocklist = new Blocklist($this->client, $this->store);
        $this->errors = new Errors((string) ($config['root'] ?? getcwd()), filter_var($config['send_source'] ?? true, FILTER_VALIDATE_BOOL), $config['entry_files'] ?? []);
        $this->trustedProxies = $config['trusted_proxies'] ?? null;
        $this->explain = filter_var($config['explain'] ?? false, FILTER_VALIDATE_BOOL);
    }

    public function enabled(): bool
    {
        return $this->apiKey !== '';
    }

    /**
     * @param array<string, string> $headers lowercase names
     * @return array<string, mixed>
     */
    public function describe(string $method, string $url, array $headers, ?string $peer, mixed $body, ?string $bodyPrefixHex): array
    {
        return [
            'ip' => ClientIp::resolve($headers, $peer, $this->trustedProxies),
            'method' => substr($method, 0, 16),
            'url' => Redactor::url($url),
            'host' => substr($headers['host'] ?? '', 0, 255),
            'user_agent' => substr($headers['user-agent'] ?? 'Unknown', 0, 512),
            'headers' => (object) Redactor::headers($headers),
            'body' => $body,
            'body_prefix_hex' => $bodyPrefixHex,
        ];
    }

    /**
     * Turns the body into something small and safe to report.
     *
     * @param array<mixed>|null $form fields PHP already parsed
     * @param callable(int): string $raw reads at most that many bytes
     * @param list<array{path: string, name: string, type: string}> $uploads
     * @return array{0: mixed, 1: string|null} the body, and the first bytes when it is a file
     */
    public static function body(string $contentType, ?array $form, callable $raw, array $uploads = []): array
    {
        $type = strtolower(trim(explode(';', $contentType, 2)[0]));
        $prefix = null;
        foreach ($uploads as $file) {
            $start = @file_get_contents($file['path'], false, null, 0, 64);
            if (is_string($start) && $start !== '') {
                // PHP has already unpacked the form, so its first lines are put back
                // for the check that compares a file with what it claims to be.
                $clean = static fn (string $text): string => substr((string) preg_replace('/[\x00-\x1f"\x7f]/', '_', $text), -120);
                $prefix = bin2hex('--upload' . "\r\n" . 'Content-Disposition: form-data; name="file"; filename="' . $clean($file['name']) . "\"\r\n"
                    . 'Content-Type: ' . $clean($file['type']) . "\r\n\r\n" . $start);
                break;
            }
        }
        if ($form || $type === 'multipart/form-data' || $type === 'application/x-www-form-urlencoded') {
            return [$form ? Redactor::data($form) : null, $prefix];
        }
        if (str_starts_with($type, 'text/') || preg_match('~^application/([\w.+-]+\+)?(json|xml)$~', $type)) {
            $text = $raw(Redactor::MAX_BODY + 1);
            return [strlen($text) > Redactor::MAX_BODY ? null : Redactor::text($text, $type), $prefix];
        }
        $start = $type === '' ? '' : $raw(512);
        return [null, $start === '' ? $prefix : bin2hex($start)];
    }

    /**
     * Asks before the site runs: in blocking mode, and on pages with a robot check.
     *
     * @param array<string, mixed> $request
     * @param array<string, string> $headers as they arrived, lowercase names
     * @return array{0: string|null, 1: int|null, 2?: array{status: int, code: string, headers: array<string, string>}}
     *     the reason to refuse, the id of the check, and how to answer when that is not a plain 403
     */
    public function check(array $request, array $headers = []): array
    {
        try {
            Steps::begin();
            $guard = $this->blocklist->guard();
            $unwanted = $guard->refuse($request['method'], $request['url'], $request['ip'], $headers['user-agent'] ?? '');
            if ($unwanted !== null) {
                return [$unwanted['detail'], null, $unwanted];
            }
            $blocking = $this->blocklist->enabled();
            if ($blocking && $this->blocklist->isBlocked($request['ip'])) {
                return [self::REFUSED, null];
            }
            if (RobotCheck::guards($this->blocklist->robotPaths(), $request['method'], $request['url'])) {
                $answer = $this->client->robot(RobotCheck::answers($headers, $request['body']), $request['host']);
                if (($answer['ok'] ?? true) === false) {
                    return [(string) ($answer['message'] ?? 'Tick the box that says you are human, then try again.'), null];
                }
            }
            $unwanted = $guard->refuseEmail($this->client, $request['method'], $request['url'], $request['body']);
            if ($unwanted !== null) {
                return [$unwanted['detail'], null, $unwanted];
            }
            if (!$blocking) {
                return [null, null];
            }
            $verdict = $this->client->report($request);
            $pulse = is_int($verdict['pulse_id'] ?? null) ? $verdict['pulse_id'] : null;
            if (($verdict['action'] ?? '') === 'block') {
                $this->blocklist->add($request['ip']);
                return ['Request blocked: ' . ($verdict['attack_type'] ?? 'attack') . ' detected by UlinziLogs.', $pulse];
            }
            return [null, $pulse];
        } catch (Throwable $problem) {
            return $this->ignore($problem, [null, null]);
        }
    }

    /** After a refusal. Keeps the count of attempts right. */
    public function refused(?int $pulse): void
    {
        try {
            if ($pulse !== null && $pulse > 0) {
                $this->client->status($pulse, 403);
            }
            $this->blocklist->refreshIfDue();
        } catch (Throwable $problem) {
            $this->ignore($problem);
        }
    }

    /**
     * Reports how a request ended. Call it once the visitor has their answer.
     *
     * @param array<string, mixed> $request from describe()
     * @param array{status: int, started?: float|null, pulse?: int|null, error?: array<string, mixed>|null,
     *     handler?: array<string, mixed>|null, body?: string|null, cors?: array<string, mixed>|null} $end
     */
    public function finish(array $request, array $end): void
    {
        try {
            $failed = !empty($end['error']) || $end['status'] >= 400;
            $cors = $end['cors'] ?? null;
            $report = $request + [
                'status_code' => $end['status'],
                'duration_ms' => isset($end['started']) ? (int) round((microtime(true) - $end['started']) * 1000) : null,
            ];
            if ($failed) {
                $report += ['release' => $this->release, 'environment' => $this->environment, 'breadcrumbs' => Steps::taken()];
            }
            if (!empty($end['error'])) {
                $report['error'] = $end['error'];
            }
            if ($failed && !empty($end['handler'])) {
                $report['handler'] = $end['handler'];
            }
            if ($failed || $cors !== null) {
                $report['response'] = ['body' => $failed ? self::answer($end['body'] ?? null) : null, 'cors' => $cors];
                if ($this->explain) {
                    $this->explainInTerminal($report);
                }
            }
            // Blocking mode already checked this one, so only a failure is news.
            if (empty($end['pulse'])) {
                $this->client->report($report);
            } elseif ($failed || $cors !== null) {
                $this->client->report($report + ['pulse_id' => $end['pulse']]);
            }
            $this->blocklist->refreshIfDue();
            if (!$this->store->usable() && random_int(1, 200) === 1) {
                error_log('UlinziLogs: cannot write to its storage folder, so blocking is off. Set storage_path to a folder PHP can write to.');
            }
        } catch (Throwable $problem) {
            $this->ignore($problem);
        }
    }

    /**
     * What a browser would need to know to accept this answer.
     *
     * @param array<string, string> $request lowercase names
     * @param callable(string): (string|null) $response
     * @return array<string, mixed>|null
     */
    public static function cors(string $method, array $request, callable $response): ?array
    {
        $origin = $request['origin'] ?? '';
        $asked = $request['access-control-request-method'] ?? null;
        $preflight = strtoupper($method) === 'OPTIONS' && $asked !== null;
        if ($origin === '' || (!$preflight && ($request['sec-fetch-mode'] ?? '') !== 'cors')) {
            return null;
        }
        return [
            'origin' => $origin, 'host' => $request['host'] ?? '', 'preflight' => $preflight, 'final' => true,
            'credentials' => isset($request['cookie']),
            'allow_origin' => $response('access-control-allow-origin'),
            'allow_methods' => $response('access-control-allow-methods'),
            'allow_headers' => $response('access-control-allow-headers'),
            'request_method' => $asked,
            'request_headers' => $request['access-control-request-headers'] ?? null,
        ];
    }

    /** A short error answer. Web pages are left out. */
    private static function answer(?string $body): mixed
    {
        if ($body === null || $body === '' || strlen($body) > 16384 || ltrim($body)[0] === '<') {
            return null;
        }
        $parsed = json_decode($body, true, 32);
        return Redactor::data(is_array($parsed) ? $parsed : substr($body, 0, 2000));
    }

    /** @param array<string, mixed> $report */
    private function explainInTerminal(array $report): void
    {
        $error = $report['error'] ?? [];
        $answer = $report['response']['body'] ?? '';
        $result = Diagnosis::diagnose([
            'status' => $report['status_code'], 'method' => $report['method'], 'url' => $report['url'],
            'type' => $error['type'] ?? '', 'message' => $error['message'] ?? '', 'frames' => $error['frames'] ?? [],
            'handler' => $report['handler'] ?? null, 'cors' => $report['response']['cors'] ?? null,
            'answer' => is_string($answer) ? $answer : (string) json_encode($answer),
        ]);
        $quiet = !$error && ($report['status_code'] < 400 ? $result['area'] !== 'cors' : in_array($report['status_code'], [401, 404], true));
        if (!$quiet) {
            @file_put_contents('php://stderr', "\n" . Diagnosis::format($result, $report['status_code']) . "\n\n");
        }
    }

    private function ignore(Throwable $problem, mixed $answer = null): mixed
    {
        if ($this->explain) {
            error_log('UlinziLogs could not report a request: ' . $problem->getMessage());
        }
        return $answer;
    }
}
