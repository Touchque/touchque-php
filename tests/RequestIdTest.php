<?php

namespace Touchque\Tests;

use PHPUnit\Framework\TestCase;
use Touchque\Config;
use Touchque\Exceptions\TouchqueAPIException;
use Touchque\Exceptions\TouchqueNetworkException;
use Touchque\RequestId;
use Touchque\Touchque;

/** X-Request-Id out and back, and the case code of a 5xx, against the shared fake Touchque API. */
class RequestIdTest extends TestCase
{
    private const USER = 'jane@acme.com';
    private static ?FakeApi $api = null;

    public static function setUpBeforeClass(): void
    {
        exec('which node', $out, $code);
        if ($code !== 0) {
            self::markTestSkipped('node is required for contract tests');
        }
        self::$api = FakeApi::start();
    }

    public static function tearDownAfterClass(): void
    {
        self::$api?->close();
    }

    protected function setUp(): void
    {
        self::$api->reset();
        self::$api->link(self::USER);
    }

    private function client(?callable $requestId = null): Touchque
    {
        return new Touchque(new Config('tq_test_key', 'test_secret', self::$api->baseUrl, 10000, null, false, $requestId));
    }

    /** @return array<int, array{method:string,path:string,requestId:?string}> */
    private function sentIds(): array
    {
        $ch = curl_init(self::$api->baseUrl . '/__test/request-ids');
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        return json_decode((string)curl_exec($ch), true) ?? [];
    }

    public function testEveryRequestSendsAGeneratedId(): void
    {
        $tq = $this->client();
        $tq->login->request(self::USER);
        $tq->login->request(self::USER);
        $ids = array_column($this->sentIds(), 'requestId');
        $this->assertCount(2, $ids);
        $this->assertMatchesRegularExpression('/^rq_[a-z2-7]{16}$/', $ids[0]);
        $this->assertMatchesRegularExpression('/^rq_[a-z2-7]{16}$/', $ids[1]);
        $this->assertNotSame($ids[0], $ids[1]);
    }

    public function testTheCallersOwnIdIsSentWhenValid(): void
    {
        $this->client(fn () => 'req-abc.123_X')->login->request(self::USER);
        $this->client(fn () => 'has space')->login->request(self::USER);
        $this->client(function () {
            throw new \RuntimeException('no context');
        })->login->request(self::USER);
        $ids = array_column($this->sentIds(), 'requestId');
        $this->assertSame('req-abc.123_X', $ids[0]);
        $this->assertStringStartsWith('rq_', $ids[1]);
        $this->assertStringStartsWith('rq_', $ids[2]);
    }

    public function testA5xxCarriesTheCaseCodeAndTheAnsweredRequestId(): void
    {
        self::$api->opts(['serverError' => true]);
        try {
            $this->client(fn () => 'mine-1')->login->request(self::USER);
            $this->fail('a 500 answer must throw');
        } catch (TouchqueAPIException $e) {
            $this->assertSame(500, $e->getStatus());
            $this->assertSame('OR-7K2P-9QXM', $e->getCaseCode());
            $this->assertSame('mine-1', $e->getRequestId());
        }
    }

    public function testA4xxCarriesTheRequestIdToo(): void
    {
        try {
            $this->client()->login->request('nobody@acme.com');
            $this->fail('an unlinked user must throw');
        } catch (TouchqueAPIException $e) {
            $this->assertGreaterThanOrEqual(400, $e->getStatus());
            $this->assertSame(array_column($this->sentIds(), 'requestId')[0], $e->getRequestId());
        }
    }

    public function testTheAnsweredIdPrefersTheHeaderThenTheBody(): void
    {
        $this->assertSame('h1', RequestId::answered("HTTP/1.1 500 x\r\nx-request-id: h1\r\n", ['requestId' => 'b1'], 's1'));
        $this->assertSame('b1', RequestId::answered("HTTP/1.1 500 x\r\n", ['requestId' => 'b1'], 's1'));
        $this->assertSame('s1', RequestId::answered("HTTP/1.1 500 x\r\n", [], 's1'));
        // A 4xx body's requestId is an approval request's id, never the X-Request-Id.
        $this->assertSame('s1', RequestId::answered("HTTP/1.1 403 x\r\n", ['requestId' => 'login-1'], 's1', 403));
    }

    public function testANetworkErrorCarriesTheIdSent(): void
    {
        $tq = new Touchque(new Config('tq_test_key', 'test_secret', 'http://127.0.0.1:1', 2000, null, false, fn () => 'mine-2'));
        try {
            $tq->login->request(self::USER);
            $this->fail('a closed port must throw');
        } catch (TouchqueNetworkException $e) {
            $this->assertSame('mine-2', $e->getRequestId());
        }
    }
}
