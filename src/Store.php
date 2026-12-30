<?php

declare(strict_types=1);

namespace UlinziLogs;

/**
 * PHP forgets everything when a request ends, so the block list and the state
 * of the connection to UlinziLogs live in two small files between requests.
 */
final class Store
{
    private ?string $dir;

    public function __construct(?string $dir, string $apiKey)
    {
        $user = function_exists('posix_geteuid') ? posix_geteuid() : get_current_user();
        $base = $dir !== null && $dir !== '' ? $dir : rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'ulinzilogs-' . $user;
        $this->dir = $this->prepare($base) ? $base . DIRECTORY_SEPARATOR . substr(hash('sha256', $apiKey), 0, 16) : null;
    }

    /** On shared hosting somebody else could make this folder first and feed us a false block list. */
    private function prepare(string $dir): bool
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        if (is_link($dir) || !is_writable($dir)) {
            return false;
        }
        return !function_exists('posix_geteuid') || @fileowner($dir) === posix_geteuid();
    }

    public function usable(): bool
    {
        return $this->dir !== null;
    }

    /** @return array<string, mixed> */
    public function read(string $name): array
    {
        if ($this->dir === null) {
            return [];
        }
        $text = @file_get_contents("{$this->dir}-{$name}.json");
        $data = $text === false ? null : json_decode($text, true);
        return is_array($data) ? $data : [];
    }

    /**
     * Changes a file while nobody else is changing it. Readers never wait and
     * never see half a file.
     *
     * @param callable(array<string, mixed>): (array<string, mixed>|null) $change null leaves it as it was
     */
    public function update(string $name, callable $change): void
    {
        if ($this->dir === null) {
            return;
        }
        $file = "{$this->dir}-{$name}.json";
        $lock = @fopen("{$this->dir}-{$name}.lock", 'c');
        if ($lock === false) {
            return;
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                return;
            }
            $data = $change($this->read($name));
            if ($data === null) {
                return;
            }
            $draft = $file . '.' . getmypid() . '.tmp';
            if (@file_put_contents($draft, json_encode($data)) !== false && !@rename($draft, $file)) {
                @unlink($draft);
            }
        } finally {
            fclose($lock);
        }
    }

    /** Runs the job unless another request is already doing it. */
    public function once(string $name, callable $job): void
    {
        $lock = $this->dir === null ? false : @fopen("{$this->dir}-{$name}.lock", 'c');
        if ($lock === false) {
            return;
        }
        try {
            if (flock($lock, LOCK_EX | LOCK_NB)) {
                $job();
            }
        } finally {
            fclose($lock);
        }
    }
}
