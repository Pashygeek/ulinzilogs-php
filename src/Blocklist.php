<?php

declare(strict_types=1);

namespace UlinziLogs;

/** Which addresses are blocked, and whether blocking is switched on in the dashboard. */
final class Blocklist
{
    private const REFRESH_SECONDS = 30;
    // On a quiet site the saved list can be hours old. Past this it is checked
    // before anybody is turned away because of it.
    private const TOO_OLD_SECONDS = 300;
    private const LOCAL_SECONDS = 3600;
    private const MAX_SERVER = 50000;
    private const MAX_LOCAL = 10000;

    /** @var array<string, mixed>|null */
    private ?array $state = null;

    public function __construct(private Client $client, private Store $store)
    {
    }

    /** @return array<string, mixed> */
    private function state(): array
    {
        if ($this->state === null) {
            $this->state = $this->store->read('blocks');
            if ((($this->state['on'] ?? false) || !empty($this->state['robot']) || !empty($this->state['guards'])) && $this->age() > self::TOO_OLD_SECONDS) {
                $this->refresh();
            }
        }
        return $this->state;
    }

    private function age(): int
    {
        return time() - (int) ($this->state['pulled'] ?? 0);
    }

    public function enabled(): bool
    {
        return (bool) ($this->state()['on'] ?? false);
    }

    /** @return list<string> paths where the dashboard asks for a robot check */
    public function robotPaths(): array
    {
        return array_values(array_filter((array) ($this->state()['robot'] ?? []), 'is_string'));
    }

    public function guard(): Guard
    {
        return new Guard((array) ($this->state()['guards'] ?? []), $this->store);
    }

    public function isBlocked(string $ip): bool
    {
        if (!ClientIp::isPublic($ip)) {
            return false;
        }
        $state = $this->state();
        return in_array($ip, $state['ips'] ?? [], true) || ($state['local'][$ip] ?? 0) > time();
    }

    /** Blocks an address here right away, without waiting for the next refresh. */
    public function add(string $ip): void
    {
        if (!ClientIp::isPublic($ip)) {
            return;
        }
        $this->store->update('blocks', static function (array $now) use ($ip): array {
            $local = array_filter($now['local'] ?? [], static fn (int $until): bool => $until > time());
            $local[$ip] = time() + self::LOCAL_SECONDS;
            $now['local'] = array_slice($local, -self::MAX_LOCAL, null, true);
            return $now;
        });
        $this->state = null;
    }

    /** Called after the visitor has their answer. */
    public function refreshIfDue(): void
    {
        $this->state();
        if ($this->age() >= self::REFRESH_SECONDS) {
            $this->refresh();
        }
    }

    private function refresh(): void
    {
        $this->store->once('refresh', function (): void {
            $answer = $this->client->blocklist();
            $this->store->update('blocks', static function (array $now) use ($answer): array {
                $now['pulled'] = time();
                if (is_bool($answer['blocking_enabled'] ?? null)) {
                    $now['on'] = $answer['blocking_enabled'];
                }
                if (is_array($answer['robot_paths'] ?? null)) {
                    $now['robot'] = array_slice($answer['robot_paths'], 0, 50);
                }
                if (is_array($answer['guards'] ?? null)) {
                    $now['guards'] = $answer['guards'];
                }
                if (is_array($answer['blocked_ips'] ?? null)) {
                    $ips = array_filter(array_slice($answer['blocked_ips'], 0, self::MAX_SERVER), 'is_string');
                    $now['ips'] = array_values(array_filter(array_map([ClientIp::class, 'normalize'], $ips), [ClientIp::class, 'isPublic']));
                    // Released in the dashboard means released here too. Very new local
                    // blocks stay, because the server may not have listed them yet.
                    $now['local'] = array_filter(
                        $now['local'] ?? [],
                        static fn (int $until, string $ip): bool => $until > time()
                            && (in_array($ip, $now['ips'], true) || $until > time() + self::LOCAL_SECONDS - self::REFRESH_SECONDS),
                        ARRAY_FILTER_USE_BOTH,
                    );
                }
                return $now;
            });
            $counts = $this->store->read('counts');
            if ($counts) {
                $this->store->update('counts', static function (array $now) use (&$counts): array {
                    $counts = $now;
                    return [];
                });
                $this->client->counts(['limits' => (object) ($counts['limits'] ?? []), 'robots' => $counts['robots'] ?? 0]);
            }
        });
        $this->state = $this->store->read('blocks');
    }
}
