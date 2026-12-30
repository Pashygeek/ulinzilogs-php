<?php

declare(strict_types=1);

namespace UlinziLogs;

use Throwable;

/** Describes what broke: the message, and the line of the developer's own code. */
final class Errors
{
    private const FATAL = [E_ERROR => 'FatalError', E_PARSE => 'ParseError', E_CORE_ERROR => 'FatalError',
        E_COMPILE_ERROR => 'CompileError', E_USER_ERROR => 'FatalError', E_RECOVERABLE_ERROR => 'FatalError'];
    private const MAX_FRAMES = 30;

    /** @param list<string> $entryFiles files every request passes through, which are never the cause */
    public function __construct(private string $root, private bool $sendSource = true, private array $entryFiles = [])
    {
    }

    /** @return array<string, mixed> */
    public function fromException(Throwable $error): array
    {
        $message = self::cleanMessage($error->getMessage());
        $cause = $error->getPrevious();
        if ($cause !== null && !str_contains($message, self::cleanMessage($cause->getMessage()))) {
            $message .= ' (caused by ' . $cause::class . ': ' . self::cleanMessage($cause->getMessage()) . ')';
        }
        $frames = $this->frames($error);
        return [
            'type' => $error::class,
            'message' => substr($message !== '' ? $message : $error::class, 0, 4000),
            'stack' => substr($this->stack($error, $frames), 0, 8000),
            'source' => 'exception',
            'frames' => $frames,
        ];
    }

    /**
     * Fatal errors, which PHP never turns into an exception.
     *
     * @param array{type: int, message: string, file: string, line: int}|null $last
     * @return array<string, mixed>|null
     */
    public function fromFatal(?array $last): ?array
    {
        if ($last === null || !isset(self::FATAL[$last['type']])) {
            return null;
        }
        $type = self::FATAL[$last['type']];
        $message = self::cleanMessage(explode("\n", $last['message'])[0]);
        if (preg_match('/^Uncaught ([\w\\\\]+): (.*?)(?: in \S+:\d+)?$/', $message, $found)) {
            [, $type, $message] = $found;
        }
        return [
            'type' => $type, 'message' => substr($message, 0, 4000), 'source' => 'exception',
            'stack' => "{$type}: {$message}\n#0 {$last['file']}({$last['line']})",
            'frames' => [$this->frame($last['file'], $last['line'], null)],
        ];
    }

    /** Laravel puts the whole query and its values in the message. Those are your customers' data. */
    private static function cleanMessage(string $message): string
    {
        return trim((string) preg_replace('/\s*\((?:Connection: [^()]*?, )?(?:[^()]*, )?SQL: .*\)\s*$/s', '', $message));
    }

    /** @return list<array<string, mixed>> oldest call first */
    private function frames(Throwable $error): array
    {
        $trace = $error->getTrace();
        $frames = [$this->frame($error->getFile(), $error->getLine(), self::name($trace[0] ?? []))];
        foreach ($trace as $i => $call) {
            if (isset($call['file'], $call['line'])) {
                $frames[] = $this->frame($call['file'], $call['line'], self::name($trace[$i + 1] ?? []));
            }
            if (count($frames) >= self::MAX_FRAMES) {
                break;
            }
        }
        $left = 3;
        foreach ($frames as &$frame) {
            if ($frame['in_app'] && $frame['line'] && $this->sendSource && $left-- > 0) {
                $frame['around'] = $this->around($frame['file'], $frame['line']);
            }
        }
        unset($frame);
        return array_reverse($frames);
    }

    /** @param array<string, mixed> $call */
    private static function name(array $call): ?string
    {
        if (!isset($call['function'])) {
            return null;
        }
        if (str_contains($call['function'], '{closure')) {
            return 'closure';
        }
        $class = isset($call['class']) ? substr((string) strrchr('\\' . $call['class'], '\\'), 1) . '::' : '';
        return $class . $call['function'];
    }

    /** @return array<string, mixed> */
    public function frame(string $file, ?int $line, ?string $function): array
    {
        $file = (string) preg_replace('/\(\d+\) : (eval\(\)\'d code|runtime-created function)$/', '', $file);
        $own = $this->isOwn($file);
        $written = $own ? self::templateOf($file) : $file;
        $code = $own && $this->sendSource && $line ? self::sourceLine($written, $line) : null;
        return [
            'file' => $this->shorten($written),
            'line' => $line, 'function' => $written === $file ? $function : null, 'code' => $code, 'in_app' => $own,
        ];
    }

    private function isOwn(string $file): bool
    {
        $path = str_replace('\\', '/', $file);
        return $path !== '' && $path[0] !== '['
            && !str_contains($path, '/vendor/')
            && !str_starts_with($path, str_replace('\\', '/', __DIR__) . '/')
            && !in_array($file, $this->entryFiles, true);
    }

    /** Laravel runs a compiled copy of each Blade file. Point at the one you wrote. */
    private static function templateOf(string $file): string
    {
        if (!str_contains(str_replace('\\', '/', $file), '/framework/views/')) {
            return $file;
        }
        $tail = @file_get_contents($file, false, null, max(0, (int) @filesize($file) - 1000));
        return $tail !== false && preg_match('~/\*\*PATH (.+?) ENDPATH\*\*/~', $tail, $found) ? $found[1] : $file;
    }

    private function shorten(string $file): string
    {
        $root = rtrim($this->root, '/\\') . DIRECTORY_SEPARATOR;
        return str_replace('\\', '/', $root !== DIRECTORY_SEPARATOR && str_starts_with($file, $root) ? substr($file, strlen($root)) : $file);
    }

    /**
     * Three lines on either side of the one that failed.
     *
     * @return array{start: int, lines: list<string>}|null
     */
    private function around(string $short, int $line): ?array
    {
        $file = is_file($short) ? $short : rtrim($this->root, '/\\') . DIRECTORY_SEPARATOR . $short;
        $all = is_file($file) && (int) @filesize($file) <= 1048576 ? (@file($file) ?: []) : [];
        $start = max(1, $line - 3);
        $lines = [];
        foreach (array_slice($all, $start - 1, $line - $start + 4) as $i => $text) {
            preg_match('/^\s*/', rtrim($text), $indent);
            $lines[] = (string) preg_replace('~[A-Za-z0-9_+/=-]{32,}~', '...', str_replace("\t", '    ', substr($indent[0], 0, 80)) . (self::sourceLine($file, $start + $i) ?? ''));
        }
        return trim(implode('', $lines)) === '' ? null : ['start' => $start, 'lines' => $lines];
    }

    /** One line of source, with the text in quotes hidden when the line handles a secret. */
    private static function sourceLine(string $file, int $line): ?string
    {
        if (!is_file($file) || (int) @filesize($file) > 1048576) {
            return null;
        }
        $lines = @file($file);
        $text = substr(trim($lines[$line - 1] ?? ''), 0, 300);
        if ($text === '') {
            return null;
        }
        preg_match_all('/[A-Za-z_]+/', $text, $words);
        foreach ($words[0] as $word) {
            if (Redactor::isSensitiveKey($word)) {
                return (string) preg_replace('/([\'"]).*?\1/', "'...'", $text);
            }
        }
        return $text;
    }

    /**
     * Built by hand because PHP's own trace text includes the values passed to
     * each function, and one of those could be a password.
     *
     * @param list<array<string, mixed>> $frames
     */
    private function stack(Throwable $error, array $frames): string
    {
        $lines = [$error::class . ': ' . self::cleanMessage($error->getMessage())];
        foreach (array_reverse($frames) as $i => $frame) {
            $lines[] = "#{$i} {$frame['file']}({$frame['line']})" . ($frame['function'] ? ": {$frame['function']}()" : '');
        }
        return implode("\n", $lines);
    }
}
