<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use UlinziLogs\Agent;
use UlinziLogs\Diagnosis;
use UlinziLogs\Errors;

final class DiagnosisTest extends TestCase
{
    public function testEveryRuleWorksInPhp(): void
    {
        $rules = json_decode((string) file_get_contents(__DIR__ . '/../src/error_rules.json'), true)['rules'];
        foreach ($rules as $rule) {
            self::assertNotFalse(@preg_match('~' . str_replace('~', '\~', $rule['re']) . '~i', ''), $rule['id']);
        }
    }

    /** @return list<array{string, string}> */
    public static function messages(): array
    {
        return [
            ['Call to a member function save() on null', 'php_null_call'],
            ['Attempt to read property "email" on null', 'php_null_property'],
            ['Trying to access array offset on value of type null', 'php_null_offset'],
            ['Undefined array key "phone"', 'php_undefined_key'],
            ['Undefined variable $total', 'php_undefined_variable'],
            ['Call to undefined method App\Models\User::orders()', 'php_undefined_member'],
            ['Call to undefined function curl_init()', 'php_undefined_member'],
            ['Class "App\Services\Mpesa" not found', 'php_class_missing'],
            ['Target class [App\Http\Controllers\PayController] does not exist.', 'php_class_missing'],
            ['App\Cart::add(): Argument #1 ($qty) must be of type int, string given', 'php_wrong_type'],
            ['Too few arguments to function App\Cart::add(), 1 passed and exactly 2 expected', 'php_few_arguments'],
            ['could not find driver', 'php_no_driver'],
            ['Maximum execution time of 30 seconds exceeded', 'php_time_limit'],
            ['Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes)', 'memory'],
            ['file_get_contents(/var/data.json): Failed to open stream: No such file or directory', 'php_open_file'],
            ['No application encryption key has been specified.', 'laravel_app_key'],
            ['Add [role] to fillable property to allow mass assignment on [App\Models\User].', 'laravel_mass_assignment'],
            ['Route [checkout] not defined.', 'laravel_route'],
            ['View [emails.welcome] not found.', 'laravel_view'],
            ['{"message":"The email field is required."}', 'laravel_required'],
            ['CSRF token mismatch.', 'csrf'],
            ["SQLSTATE[42S02]: Base table or view not found: 1146 Table 'shop.orders' doesn't exist", 'db_missing_table'],
            ['SQLSTATE[HY000] [2002] Connection refused', 'db_connect'],
            ["SQLSTATE[HY000] [1045] Access denied for user 'root'@'localhost'", 'db_auth'],
            ['cURL error 60: SSL certificate problem: unable to get local issuer certificate', 'ssl'],
            ['cURL error 28: Operation timed out after 30001 milliseconds', 'upstream_timeout'],
        ];
    }

    #[DataProvider('messages')]
    public function testKnownMessages(string $message, string $rule): void
    {
        self::assertSame($rule, Diagnosis::explain($message)['rule'] ?? null);
    }

    public function testPointsAtTheLineAndLeavesOutTheValues(): void
    {
        $errors = new Errors(dirname(__DIR__));
        $error = $this->failWith('hunter2-value');
        $payload = $errors->fromException($error);
        $where = Diagnosis::diagnose(['type' => $payload['type'], 'message' => $payload['message'], 'frames' => $payload['frames'], 'status' => 500, 'url' => '/api/pay'])['where'];
        self::assertSame(['tests/DiagnosisTest.php', $error->getLine(), 'DiagnosisTest::failWith'], [$where['file'], $where['line'], $where['function']]);
        self::assertStringContainsString('RuntimeException', (string) $where['code']);
        self::assertStringContainsString('the real reason', $payload['message']);
        self::assertStringNotContainsString('hunter2-value', $payload['stack'] . $payload['message']);
    }

    private function failWith(string $value): RuntimeException
    {
        return new RuntimeException('It broke', 0, new LogicException('the real reason'));
    }

    public function testQueriesAndTheirValuesStayOnTheServer(): void
    {
        $payload = (new Errors('/'))->fromException(new RuntimeException(
            "SQLSTATE[42S22]: Unknown column 'phon' in 'field list' (Connection: mysql, SQL: select * from `users` where `email` = amina@example.com and (`a` = 1))",
        ));
        self::assertSame("SQLSTATE[42S22]: Unknown column 'phon' in 'field list'", $payload['message']);
    }

    public function testFatalErrors(): void
    {
        $errors = new Errors('/app');
        self::assertNull($errors->fromFatal(['type' => E_WARNING, 'message' => 'x', 'file' => '/app/a.php', 'line' => 1]));
        $payload = $errors->fromFatal(['type' => E_ERROR, 'message' => "Uncaught Error: Class \"Foo\" not found in /app/a.php:3\nStack trace:\n#0 {main}", 'file' => '/app/a.php', 'line' => 3]);
        self::assertSame(['Error', 'Class "Foo" not found', 'a.php', 3], [$payload['type'], $payload['message'], $payload['frames'][0]['file'], $payload['frames'][0]['line']]);
    }

    public function testCors(): void
    {
        $seen = Agent::cors('GET', ['origin' => 'https://app.io', 'host' => 'api.io', 'sec-fetch-mode' => 'cors'], static fn (): ?string => null);
        self::assertSame('cors_missing', Diagnosis::diagnose(['status' => 200, 'url' => '/api/blogs', 'cors' => $seen])['rule']);
        self::assertNull(Agent::cors('GET', ['origin' => 'https://app.io'], static fn (): ?string => null));
    }

    public function testEveryGatewayIsKnownByName(): void
    {
        $seen = ['status' => 500, 'method' => 'POST', 'url' => '/orders', 'type' => 'BadRequestError', 'message' => 'The amount must be an integer.'];
        $found = Diagnosis::diagnose($seen + ['frames' => [['file' => 'vendor/razorpay/razorpay/src/Request.php', 'in_app' => false]]]);
        self::assertSame(['gateway_amount_format', 'A Razorpay payment did not go through'], [$found['rule'], $found['title']]);
        $other = Diagnosis::diagnose(['status' => 402, 'url' => '/pay', 'answer' => 'Paystack 1032']);
        self::assertSame('http_402', $other['rule']);
    }
}
