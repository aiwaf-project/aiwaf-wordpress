<?php

use PHPUnit\Framework\TestCase;

final class WordPressTest extends TestCase
{
    private function request(string $scenario, int $expected = 200, string $profile = 'balanced',
                             int $id = 200, string $method = 'GET', string $path = '/',
                             array $extra = [], string $body = '', bool $logged = false): string
    {
        $headers = ['Scenario: '.$scenario, 'Client-Id: '.$id, 'Profile: '.$profile, 'Logged-In: '.(int)$logged];
        $browser = (require __DIR__.'/cases.php')['browser'];
        foreach ($extra + (str_starts_with($extra['HTTP_USER_AGENT'] ?? '', 'WordPress/') ? [] : $browser) as $name => $value) {
            $headers[] = str_replace('_', '-', preg_replace('/^HTTP_/', '', $name)).': '.$value;
        }
        $context = stream_context_create(['http'=>[
            'method'=>$method, 'header'=>$headers, 'content'=>$body, 'ignore_errors'=>true,
            'follow_location'=>0, 'timeout'=>5,
        ]]);
        $result = file_get_contents(getenv('AIWAF_TEST_URL').$path, false, $context);
        $responseHeaders = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : $http_response_header;
        self::assertSame($expected, (int)explode(' ', $responseHeaders[0])[1], $path.' '.$result);
        return $result;
    }

    public static function requests(): iterable
    {
        $fixtures = require __DIR__.'/cases.php';
        foreach (['balanced', 'strict'] as $offset => $profile) {
            foreach ($fixtures['cases'] as $index => [$label,$method,$uri,$headers,$body,$expect]) {
                yield "$profile $label" => [$profile, 1 + $offset*50 + $index, $method, $uri, $headers,
                    $body, in_array($label, $fixtures['loggedIn'], true), $expect];
            }
        }
    }

    /** @dataProvider requests */
    public function testReplay($profile,$id,$method,$uri,$headers,$body,$logged,$expect): void
    {
        $result = $this->request('request', $expect === 'ok' ? 200 : 403, $profile, $id,
            $method,$uri,$headers,$body,$logged);
        self::assertSame($expect === 'ok', $result === 'allowed');
    }

    public function testEditorExceptionsRequirePermissionAndNonce(): void
    {
        foreach (['no-edit'=>'abc123', 'invalid-nonce'=>'wrong'] as $scenario=>$nonce) {
            $this->request($scenario, 403, 'balanced', 151, 'POST', '/wp-json/wp/v2/posts/12',
                ['CONTENT_TYPE'=>'application/json','HTTP_X_WP_NONCE'=>$nonce],
                '{"content":"<code>SELECT * FROM users WHERE id=1</code>"}', true);
        }
    }

    public function testMonitorReportsWithoutBlocking(): void
    {
        self::assertSame('allowed', $this->request('request', 200, 'monitor', 152, 'GET', '/fake.php'));
        self::assertStringContainsString('Monitor 403', $this->request('admin'));
    }

    public function testSettingsPermissions(): void
    {
        self::assertSame('', $this->request('subscriber'));
        self::assertStringContainsString('settings-aiwaf_wp_settings', $this->request('admin'));
    }

    public function testSettingsSanitization(): void
    {
        [$bad,$good] = json_decode($this->request('sanitize'), true);
        self::assertSame('balanced', $bad['profile']);
        self::assertSame('strict', $good['profile']);
        self::assertTrue($good['training']);
        self::assertFalse($bad['bot_lists']);
        self::assertTrue($good['bot_lists']);
        self::assertFalse($good['logs']);
    }

    public function testUnwritableUploadsAreReported(): void
    {
        self::assertStringContainsString('AIWAF is inactive', $this->request('unsafe'));
    }

    public function testStorageFailureAndConfigRecovery(): void
    {
        self::assertStringContainsString('Firewall unavailable', $this->request('failed', 503));
        self::assertStringContainsString('Emergency recovery', $this->request('bypass'));
    }

    public function testMiddlewareExceptionsMatchOnlyTheExactPath(): void
    {
        $query = '?id=1%27%20OR%201=1--';
        self::assertSame('allowed', $this->request('exceptions', 200, 'balanced', 170, 'GET', '/allowed'.$query));
        $this->request('exceptions', 403, 'balanced', 170, 'GET', '/allowed/child'.$query);
        self::assertSame('allowed', $this->request('disabled', 200, 'balanced', 170, 'GET', '/other'.$query));
    }

    public function testDailyTrainingAndDeactivation(): void
    {
        [$scheduled,$after,$status] = json_decode($this->request('cron'), true);
        self::assertSame([['daily','aiwaf_wp_training']], $scheduled);
        self::assertSame([], $after);
        self::assertStringContainsString('UTC', $status);
    }

    public function testDailyBotListsDownload(): void
    {
        [$scheduled, $after, $asked, $saved, $failed] = json_decode($this->request('bot-lists'), true);
        self::assertSame([['daily', 'aiwaf_wp_bot_lists']], $scheduled);
        self::assertSame([], $after);
        // Only the AI search bots and assistants allowed by default, without the site's address in the User-Agent.
        self::assertEqualsCanonicalizing(['https://openai.com/searchbot.json', 'https://openai.com/chatgpt-user.json',
            'https://claude.com/crawling/bots.json', 'https://www.perplexity.ai/perplexitybot.json',
            'https://www.perplexity.ai/perplexity-user.json'], array_keys($asked));
        self::assertSame(['aiwaf-bot-lists'], array_values(array_unique($asked)));
        self::assertEqualsCanonicalizing(['https://openai.com/searchbot.json', 'https://openai.com/chatgpt-user.json',
            'https://claude.com/crawling/bots.json'], $saved);
        self::assertEquals(['https://www.perplexity.ai/perplexitybot.json' => 'HTTP 503',
            'https://www.perplexity.ai/perplexity-user.json' => 'HTTP 503'], $failed);
    }

    public function testRepeatedShutdownRecordsOnce(): void
    {
        self::assertSame('1', $this->request('record', 200, 'balanced', 153));
    }

    public function testSharedCounter(): void
    {
        if (!extension_loaded('pdo_sqlite')) self::markTestSkipped('Requires PDO SQLite');
        self::assertSame('allowed', $this->request('rate', 200, 'balanced', 154));
        $this->request('rate', 429, 'balanced', 154);
    }
}
