<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * Talks to UlinziLogs. Every call has a short time limit and none of them
 * throws. After three failures in a row it stops trying for 30 seconds, so an
 * outage on our side costs your visitors nothing.
 */
final class Client
{
    public const VERSION = '0.3.0';
    public const DEFAULT_URL = 'https://ulinzilogs-backend-production.up.railway.app/v1/ingest';

    private const FAILURES_ALLOWED = 3;
    private const PAUSE_SECONDS = 30;
    private const MAX_ANSWER = 65536;
    private const MAX_BLOCKLIST = 4194304;

    private string $url;

    public function __construct(
        private string $apiKey,
        private string $appName,
        ?string $ingestUrl,
        private float $timeout,
        private Store $store,
    ) {
        $this->url = rtrim(trim($ingestUrl ?: self::DEFAULT_URL), '/');
    }

    /** @param array<string, mixed> $payload */
    public function report(array $payload): ?array
    {
        return $this->call('POST', $this->url, $payload + ['app_name' => $this->appName]);
    }

    public function status(int $pulseId, int $status): void
    {
        $this->call('PATCH', $this->endpoint('pulse-status'), ['pulse_id' => $pulseId, 'status_code' => $status]);
    }

    /**
     * Asks whether a robot check answer is good. Null means nobody could say.
     *
     * @param list<string> $answers
     */
    public function robot(array $answers, string $host): ?array
    {
        return $this->call('POST', $this->endpoint('robot-check'), ['answers' => $answers, 'host' => $host]);
    }

    /** Only the part after the @ is sent. Null means nobody could say. */
    public function email(string $domain): ?array
    {
        return $this->call('POST', $this->endpoint('email-check'), ['domain' => $domain]);
    }

    /** @param array<string, mixed> $counts how many requests this site turned away by itself */
    public function counts(array $counts): void
    {
        $this->call('POST', $this->endpoint('guard-counts'), $counts);
    }

    public function blocklist(): ?array
    {
        return $this->call('GET', $this->endpoint('blocklist'), null);
    }

    private function endpoint(string $name): string
    {
        return preg_replace('~/ingest$~', '', $this->url) . '/' . $name;
    }

    /** @param array<string, mixed>|null $payload */
    private function call(string $method, string $url, ?array $payload): ?array
    {
        if ($this->apiKey === '' || !$this->mayTry()) {
            return null;
        }
        $limit = $method === 'GET' ? self::MAX_BLOCKLIST : self::MAX_ANSWER;
        $answer = '';
        $curl = curl_init($url);
        if ($curl === false) {
            return null;
        }
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => ['X-API-KEY: ' . $this->apiKey, 'Content-Type: application/json', 'Accept: application/json', 'Expect:'],
            CURLOPT_USERAGENT => 'ulinzilogs-php/' . self::VERSION,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$answer, $limit): int {
                $answer .= $chunk;
                return strlen($answer) > $limit ? 0 : strlen($chunk);
            },
        ];
        if ($payload !== null) {
            $options[CURLOPT_POSTFIELDS] = (string) json_encode(
                $payload,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR,
            );
        }
        curl_setopt_array($curl, $options);
        $done = curl_exec($curl);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        $problem = curl_error($curl);
        unset($curl);

        if ($done === false || $status === 0) {
            $this->failed("cannot reach the server ({$problem})");
            return null;
        }
        if ($status >= 500 || in_array($status, [401, 403, 404, 429], true)) {
            $this->failed($status === 401 ? 'the API key was not accepted. Check that the project exists' : "the server answered {$status}");
            return null;
        }
        $this->worked();
        $data = $status < 300 ? json_decode($answer, true) : null;
        return is_array($data) ? $data : null;
    }

    private function mayTry(): bool
    {
        $state = $this->store->read('link');
        if (($state['failures'] ?? 0) < self::FAILURES_ALLOWED) {
            return true;
        }
        if (($state['until'] ?? 0) > time()) {
            return false;
        }
        // The pause is over. One request tries again while the others wait.
        $mine = false;
        $this->store->update('link', function (array $now) use (&$mine): ?array {
            if (($now['until'] ?? 0) > time()) {
                return null;
            }
            $mine = true;
            return ['until' => time() + (int) ceil($this->timeout) + 1] + $now;
        });
        return $mine;
    }

    private function worked(): void
    {
        if (($this->store->read('link')['failures'] ?? 0) > 0) {
            $this->store->update('link', static fn (): array => []);
        }
    }

    private function failed(string $why): void
    {
        $warn = false;
        $this->store->update('link', static function (array $now) use (&$warn): array {
            $now['failures'] = ($now['failures'] ?? 0) + 1;
            $now['until'] = time() + self::PAUSE_SECONDS;
            if (($now['warned'] ?? 0) < time() - 60) {
                $warn = true;
                $now['warned'] = time();
            }
            return $now;
        });
        if ($warn) {
            error_log("UlinziLogs: {$why}. Your site is not affected.");
        }
    }
}
