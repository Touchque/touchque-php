<?php

namespace Touchque\Tests;

use PHPUnit\Framework\TestCase;
use Touchque\Config;
use Touchque\Exceptions\TouchqueAPIException;
use Touchque\Exceptions\TouchqueConfigException;
use Touchque\Resources\ActionTypes;
use Touchque\Touchque;

/**
 * Touchque Actions in the PHP SDK: every management call sends exactly what
 * the shared vectors (fixtures/actions-api-vectors.json) say, against the
 * shared fake Touchque API, signed like the real API.
 */
class ActionsTest extends TestCase
{
    private static FakeApi $api;
    private static array $vectors;

    public static function setUpBeforeClass(): void
    {
        self::$api = FakeApi::start();
        self::$vectors = json_decode((string)file_get_contents(__DIR__ . '/../fixtures/actions-api-vectors.json'), true);
    }

    public static function tearDownAfterClass(): void
    {
        self::$api->close();
    }

    private function client(): Touchque
    {
        return new Touchque(new Config('tq_test_key', 'test_secret', self::$api->baseUrl));
    }

    private function call(Touchque $tq, string $name, array $a)
    {
        $acts = $tq->actions;
        switch ($name) {
            case 'deploy': return $acts->deploy($a['slug'], ['trigger' => $a['trigger'], 'code' => $a['code'], 'secrets' => $a['secrets'], 'name' => $a['name']]);
            case 'deployTemplate': return $acts->deploy($a['slug'], ['trigger' => $a['trigger'], 'template' => $a['template'], 'onFailure' => $a['onFailure']]);
            case 'deployLoosening': return $acts->deploy($a['slug'], ['trigger' => $a['trigger'], 'code' => $a['code'], 'capabilities' => $a['capabilities'], 'allowedHosts' => $a['allowedHosts']]);
            case 'list': return $acts->list();
            case 'get': return $acts->get($a['slug']);
            case 'version': return $acts->version($a['slug'], $a['number']);
            case 'update': return $acts->update($a['slug'], ['enabled' => $a['enabled']]);
            case 'rollback': return $acts->rollback($a['slug'], $a['version']);
            case 'rollbackPrevious': return $acts->rollback($a['slug']);
            case 'test': return $acts->test(['trigger' => $a['trigger'], 'code' => $a['code'], 'eventId' => $a['eventId']]);
            case 'testDeployed': return $acts->test(['slug' => $a['slug'], 'event' => $a['event']]);
            case 'dryRun': return $acts->dryRun(['trigger' => $a['trigger'], 'code' => $a['code'], 'replaces' => $a['replaces'], 'limit' => $a['limit']]);
            case 'events': return $acts->events(['trigger' => $a['trigger'], 'limit' => $a['limit']]);
            case 'logs': return $acts->logs($a['slug'], ['limit' => $a['limit']]);
            case 'metrics': return $acts->metrics($a['slug'], $a['window']);
            case 'triggers': return $acts->triggers();
            case 'templates': return $acts->templates();
            case 'renderTemplate': return $acts->renderTemplate($a['id'], $a['trigger'], $a['params']);
            case 'setSecret': return $acts->secrets->set($a['name'], $a['value']);
            case 'listSecrets': return $acts->secrets->list();
            case 'deleteSecret': return $acts->secrets->delete($a['name']);
            case 'delete': return $acts->delete($a['slug']);
        }
        throw new \LogicException("no mapping for $name");
    }

    public function testActionsApiVectors(): void
    {
        $tq = $this->client();
        foreach (self::$vectors['calls'] as $v) {
            $result = $this->call($tq, $v['name'], $v['args']);
            $calls = self::$api->calls();
            $last = end($calls);
            $this->assertSame($v['request']['method'], $last['method'], $v['name']);
            $this->assertSame($v['request']['path'], $last['path'], $v['name']);
            parse_str((string)parse_url($last['url'], PHP_URL_QUERY), $query);
            $this->assertEquals($v['request']['query'] ?? [], $query, $v['name']);
            if (!in_array($v['request']['method'], ['GET', 'DELETE'], true)) {
                $this->assertEquals($v['request']['body'] ?? [], $last['body'], $v['name']);
            }
            foreach ($v['expect'] ?? [] as $path => $want) {
                $got = $result;
                foreach (explode('.', $path) as $k) {
                    $got = is_array($got) ? ($got[$k] ?? null) : null;
                }
                $this->assertSame($want, $got, "{$v['name']} $path");
            }
        }
    }

    public function testContextIsPassedThrough(): void
    {
        $tq = $this->client();
        self::$api->link('ctx@example.com');
        $tq->login->request('ctx@example.com', 'LOGIN', null, null, null, false, false, null, null, ['roles' => ['admin'], 'amount' => 2500]);
        $calls = self::$api->calls();
        $this->assertEquals(self::$vectors['context']['loginRequest']['body'], end($calls)['body']);
        $tq->risk->check(['externalUsername' => 'ctx@example.com', 'type' => 'LOGIN', 'context' => ['roles' => ['admin']]]);
        $calls = self::$api->calls();
        $this->assertEquals(self::$vectors['context']['riskCheck']['body'], end($calls)['body']);
    }

    public function testLooseningVersionWaitsForThePhone(): void
    {
        $tq = $this->client();
        $res = $tq->actions->deploy('silent-office', ['trigger' => 'risk.check', 'code' => 'exports.onExecute = (e, api) => api.allowSilent("office");', 'capabilities' => ['allow_silent']]);
        $this->assertFalse($res['deployed']);
        $this->assertTrue($res['approval']['required']);
        self::$api->approveVersion('silent-office', 1);
        $this->assertSame(1, $tq->actions->get('silent-office')['action']['activeVersion']);
    }

    public function testBadInputIsRefusedBeforeAnyRequest(): void
    {
        $tq = $this->client();
        foreach ([
            fn () => $tq->actions->deploy('Bad Slug', ['trigger' => 'login.request', 'code' => 'x']),
            fn () => $tq->actions->deploy('no-code', ['trigger' => 'login.request']),
            fn () => $tq->actions->deploy('typo', ['trigger' => 'login.request', 'code' => 'x', 'onFaliure' => 'deny']),
            fn () => $tq->actions->secrets->set('lowercase', 'v'),
        ] as $i => $fn) {
            try {
                $fn();
                $this->fail("case $i did not throw");
            } catch (TouchqueConfigException $e) {
                $this->assertNotSame('', $e->getMessage());
            }
        }
    }

    public function testActionTypesMoved(): void
    {
        $tq = $this->client();
        $tq->actionTypes->define('EXPORT_DATA', 'Export data', null, true);
        $calls = self::$api->calls();
        $last = end($calls);
        $this->assertSame(['POST', '/action-types', ['type' => 'EXPORT_DATA', 'name' => 'Export data', 'critical' => true]], [$last['method'], $last['path'], $last['body']]);
    }

    public function testSecondThoughtAndALookAlikeDestination(): void
    {
        $tq = $this->client();
        $t = $tq->actionTypes->define('PAYOUT', 'Payout', null, null, ['questions' => ['someone_guiding', 'safe_account'], 'locale' => 'en']);
        $this->assertSame(['questions' => ['someone_guiding', 'safe_account'], 'locale' => 'en'], $t['secondThought']);
        $tq->actionTypes->define('PAYOUT', 'Payout');
        $calls = self::$api->calls();
        $this->assertArrayNotHasKey('secondThought', end($calls)['body']);

        self::$api->link('payee@example.com');
        $r = $tq->login->request('payee@example.com', 'LOGIN', null, null, null, false, false, null, null, null, null, null, null,
            ['mfa' => new \DateTimeImmutable('2026-10-26T08:00:00+00:00'), 'device' => 1761465600000],
            ['kind' => 'iban', 'value' => 'TR33 0006 1005 1978 6000 0013 26', 'known' => ['TR33 0006 1005 1978 6457 8413 26']],
            'en');
        $this->assertSame(['known' => false, 'lookalike' => [['field' => 'iban', 'reason' => 'same_start_and_end', 'similarTo' => 'TR33…1326']]], $r['destination']);
        $calls = self::$api->calls();
        $body = end($calls)['body'];
        $this->assertSame(['mfa' => '2026-10-26T08:00:00+00:00', 'device' => 1761465600000], $body['securityChanges']);
        $this->assertSame('en', $body['locale']);
    }

    public function testActionTypeCategory(): void
    {
        $this->assertSame(['sign_in', 'payment', 'transfer', 'account', 'security', 'data_access', 'admin', 'other'], ActionTypes::CATEGORIES);
        $tq = $this->client();
        $find = function () use ($tq): array {
            foreach ($tq->actionTypes->list() as $t) {
                if ($t['type'] === 'CATEGORIZED') {
                    return $t;
                }
            }
            $this->fail('CATEGORIZED is not listed');
        };

        // Sent as given; Touchque stores it lower-case and returns it.
        $t = $tq->actionTypes->define('CATEGORIZED', 'Categorized', null, null, null, 'Payment');
        $calls = self::$api->calls();
        $this->assertSame(['type' => 'CATEGORIZED', 'name' => 'Categorized', 'category' => 'Payment'], end($calls)['body']);
        $this->assertSame('payment', $t['category']);
        $this->assertSame('payment', $find()['category']);

        // Left out: not sent, the category stays.
        $tq->actionTypes->define('CATEGORIZED', 'Categorized', null, true);
        $calls = self::$api->calls();
        $this->assertArrayNotHasKey('category', end($calls)['body']);
        $this->assertSame('payment', $find()['category']);

        // Null clears it.
        $t = $tq->actionTypes->define('CATEGORIZED', 'Categorized', null, null, null, null);
        $calls = self::$api->calls();
        $body = end($calls)['body'];
        $this->assertArrayHasKey('category', $body);
        $this->assertNull($body['category']);
        $this->assertNull($t['category']);
        $this->assertNull($find()['category']);

        // An unknown value is the API's 400, naming the field.
        try {
            $tq->actionTypes->define('CATEGORIZED', 'Categorized', null, null, null, 'shopping');
            $this->fail('an unknown category was accepted');
        } catch (TouchqueAPIException $e) {
            $this->assertSame(400, $e->getStatus());
            $this->assertSame('invalid_request', $e->getErrorCode());
            $this->assertSame('category', $e->getData()['field']);
        }
    }
}
