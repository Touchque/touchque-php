<?php

namespace Touchque\Tests;

use PHPUnit\Framework\TestCase;
use Touchque\Config;
use Touchque\Exceptions\TouchqueAPIException;
use Touchque\Exceptions\TouchqueErrorCodes;
use Touchque\Exceptions\TouchqueRiskUnavailableException;
use Touchque\Touchque;

/**
 * The risk-fit contract against the shared fake Touchque API (a real, signed HTTP round trip):
 * what each call sends (read back from the fake's records) and what the SDK makes of the answers:
 * riskLevel, correlation ids, the page's Device risk identification ('' included, cut to 64), the
 * evidence of the offline QR and code, passkey sign-in and recovery, and the new refusals. Same
 * scenarios as the Node SDK's riskFit.contract tests.
 */
class RiskFitContractTest extends TestCase
{
    private const USER = 'jane@acme.com';
    private const CORRELATION_ID = '/^[A-Za-z0-9._:-]{8,128}$/';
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

    private function tq(): Touchque
    {
        return new Touchque(new Config('tq_test_key', 'test_secret', self::$api->baseUrl));
    }

    private static function longId(): string
    {
        return 'dre_' . str_repeat('z', 90);
    }

    /** The last request the fake took. */
    private function lastRequest(): array
    {
        $requests = self::$api->requests();
        return $requests[count($requests) - 1];
    }

    private function refusal(callable $call): TouchqueAPIException
    {
        try {
            $call();
        } catch (TouchqueAPIException $e) {
            return $e;
        }
        $this->fail('expected a TouchqueAPIException');
    }

    public function testThePagesIdentificationGoesWheneverItIsAStringEmptyAsItIsALongOneCut(): void
    {
        $tq = $this->tq();
        $sent = $tq->login->request(self::USER, deviceRiskRequestId: '');
        $this->assertSame(['externalUsername' => self::USER, 'type' => 'LOGIN', 'deviceRiskRequestId' => ''], self::$api->lastBody('/login/request'));
        $this->assertSame('low', $sent['riskLevel']);
        $this->assertSame('', $this->lastRequest()['deviceRiskRequestId']);
        $tq->login->request(self::USER, deviceRiskRequestId: self::longId());
        $this->assertSame(substr(self::longId(), 0, 64), $this->lastRequest()['deviceRiskRequestId']);
        // Left out (null): a page without the tag.
        $tq->login->request(self::USER);
        $this->assertSame(['externalUsername' => self::USER, 'type' => 'LOGIN'], self::$api->lastBody('/login/request'));
        $tq->risk->check(['externalUsername' => self::USER, 'deviceRiskRequestId' => '']);
        $this->assertSame(['externalUsername' => self::USER, 'deviceRiskRequestId' => ''], self::$api->lastCheck());
    }

    public function testTheSilentChecksCorrelationIdLinksThePushThatFollowsAndAMadeUpOneIsIgnored(): void
    {
        $tq = $this->tq();
        $risk = $tq->risk->check(['externalUsername' => self::USER, 'browserProof' => 'p']);
        $this->assertTrue($risk['prompt']);
        $this->assertMatchesRegularExpression(self::CORRELATION_ID, $risk['correlationId']);
        $tq->login->request(self::USER, parentCorrelationId: $risk['correlationId'], passkeyCapable: true);
        $this->assertSame(
            ['externalUsername' => self::USER, 'type' => 'LOGIN', 'parentCorrelationId' => $risk['correlationId'], 'passkeyCapable' => true],
            self::$api->lastBody('/login/request')
        );
        $last = $this->lastRequest();
        $this->assertSame([$risk['correlationId'], true], [$last['parentCorrelationId'], $last['passkeyCapable']]);
        $tq->login->request(self::USER, parentCorrelationId: 'not-one-of-mine-0001');
        $last = $this->lastRequest();
        $this->assertSame([null, false], [$last['parentCorrelationId'], $last['passkeyCapable']]);
        // Another user's check does not link this user's push.
        self::$api->link('bob@acme.com');
        $bobs = $tq->risk->check(['externalUsername' => 'bob@acme.com']);
        $tq->login->request(self::USER, parentCorrelationId: $bobs['correlationId']);
        $this->assertNull($this->lastRequest()['parentCorrelationId']);
    }

    public function testRiskLevelIsOnTheAnswerAndOnTheStatus(): void
    {
        self::$api->opts(['riskLevel' => 'high']);
        $tq = $this->tq();
        $sent = $tq->login->request(self::USER);
        $this->assertSame('high', $sent['riskLevel']);
        $this->assertSame('high', $tq->login->status($sent['requestId'])['riskLevel']);
    }

    public function testNoVerdictRefusesThePushRetryablyAndTheSilentCheckAsks(): void
    {
        self::$api->opts(['riskUnavailable' => true]);
        $tq = $this->tq();
        $err = $this->refusal(fn () => $tq->login->request(self::USER));
        $this->assertInstanceOf(TouchqueRiskUnavailableException::class, $err);
        $this->assertSame(
            [503, TouchqueErrorCodes::RISK_UNAVAILABLE, 30, true, 'REF-USE'],
            [$err->getStatus(), $err->getErrorCode(), $err->getRetryAfter(), $err->isRetryable(), $err->getCaseCode()]
        );
        $risk = $tq->risk->check(['externalUsername' => self::USER]);
        $this->assertTrue($risk['prompt']);
        $this->assertSame(['checks_incomplete'], array_column($risk['reasons'], 'code'));
        $this->assertMatchesRegularExpression(self::CORRELATION_ID, $risk['correlationId']);
    }

    public function testAnActionsRefusalIsBlockedWithReasonAction(): void
    {
        self::$api->opts(['actionDeny' => true]);
        $tq = $this->tq();
        $err = $this->refusal(fn () => $tq->login->request(self::USER));
        $this->assertNotInstanceOf(TouchqueRiskUnavailableException::class, $err);
        $this->assertFalse($err->isRetryable());
        $this->assertSame(
            [403, TouchqueErrorCodes::BLOCKED, 'action', 'REF-USE'],
            [$err->getStatus(), $err->getErrorCode(), $err->getReason(), $err->getCaseCode()]
        );
    }

    public function testTheOfflineQrAndCodeCarryThePagesEvidenceAndAnswerTheDecision(): void
    {
        $tq = $this->tq();
        $ch = $tq->offline->challenge(self::USER, 'SEND_MONEY', ['Amount' => '5'], requireNumberMatch: true,
            deviceRiskRequestId: '', clientSignals: 'cs1', deviceRisk: 'REPORT', securityChanges: ['password' => '2026-11-20T08:00:00.000Z'],
            context: ['plan' => 'pro'], passkeyCapable: true);
        $this->assertSame([
            'externalUsername' => self::USER, 'type' => 'SEND_MONEY', 'details' => ['Amount' => '5'], 'requireNumberMatch' => true,
            'clientSignals' => 'cs1', 'deviceRisk' => 'REPORT', 'deviceRiskRequestId' => '', 'context' => ['plan' => 'pro'],
            'securityChanges' => ['password' => '2026-11-20T08:00:00.000Z'], 'passkeyCapable' => true,
        ], self::$api->lastBody('/offline/challenge'));
        $this->assertSame(['47', 'QRC-2QX', 'low'], [$ch['challengeCode'], $ch['caseCode'], $ch['riskLevel']]);
        $this->assertSame(['critical_action'], array_column($ch['reasons'], 'code'));

        $ok = $tq->offline->verifyTotp(self::USER, '123456', userAgent: 'UA', deviceRiskRequestId: self::longId());
        $this->assertSame(
            ['externalUsername' => self::USER, 'code' => '123456', 'type' => 'LOGIN', 'userAgent' => 'UA', 'deviceRiskRequestId' => substr(self::longId(), 0, 64)],
            self::$api->lastBody('/offline/totp/verify')
        );
        $this->assertSame(['approved' => true, 'externalUsername' => self::USER, 'caseCode' => 'TTP-2QX', 'riskLevel' => 'low'], $ok);
    }

    public function testTheOfflineRefusalsNameWhatAskedAndNoVerdictThrows(): void
    {
        $tq = $this->tq();
        self::$api->opts(['passkeyRequired' => 'action']);
        $this->assertSame(
            ['approved' => false, 'reason' => 'passkey_required', 'attemptsLeft' => null, 'detail' => 'action', 'caseCode' => 'REF-USE'],
            $tq->offline->verifyTotp(self::USER, '123456')
        );
        $err = $this->refusal(fn () => $tq->offline->challenge(self::USER));
        $this->assertSame([403, 'passkey_required', 'action'], [$err->getStatus(), $err->getErrorCode(), $err->getReason()]);

        self::$api->opts(['passkeyRequired' => null, 'phoneNotAttested' => true]);
        $this->assertSame(['approved' => false, 'reason' => 'phone_not_attested', 'attemptsLeft' => null], $tq->offline->verifyTotp(self::USER, '123456'));
        $err = $this->refusal(fn () => $tq->offline->challenge(self::USER));
        $this->assertSame([403, TouchqueErrorCodes::PHONE_NOT_ATTESTED], [$err->getStatus(), $err->getErrorCode()]);
        $err = $this->refusal(fn () => $tq->offline->issueDevicePack(self::USER, ['id' => 'pc-1', 'name' => 'LAPTOP'], 'jane'));
        $this->assertSame([403, TouchqueErrorCodes::PHONE_NOT_ATTESTED], [$err->getStatus(), $err->getErrorCode()]);

        self::$api->opts(['phoneNotAttested' => null, 'actionDeny' => true]);
        $res = $tq->offline->verifyTotp(self::USER, '123456');
        $this->assertSame([false, 'blocked', 'action'], [$res['approved'], $res['reason'], $res['detail']]);

        self::$api->opts(['actionDeny' => null, 'riskUnavailable' => true]);
        $this->assertInstanceOf(TouchqueRiskUnavailableException::class, $this->refusal(fn () => $tq->offline->verifyTotp(self::USER, '123456')));
        $err = $this->refusal(fn () => $tq->offline->challenge(self::USER));
        $this->assertInstanceOf(TouchqueRiskUnavailableException::class, $err);
        $this->assertSame([503, 30, true, 'REF-USE'], [$err->getStatus(), $err->getRetryAfter(), $err->isRetryable(), $err->getCaseCode()]);
    }

    public function testTheCodesRefusalsNameWhatRefusedItInBlockedByAsTheApiAnswers(): void
    {
        $tq = $this->tq();
        self::$api->opts(['passkeyRequired' => 'risk']);
        $res = $tq->offline->verifyTotp(self::USER, '123456', passkeyCapable: true);
        $this->assertSame(['passkey_required', 'risk'], [$res['reason'], $res['detail']]);

        $offline = $tq->offline;
        $refuse = function (array $body) use ($offline): array {
            $m = new \ReflectionMethod($offline, 'notApprovedAsResult');
            $m->setAccessible(true);
            return $m->invoke($offline, function () use ($body): array {
                throw new TouchqueAPIException('refused', 403, $body);
            });
        };
        $this->assertSame(
            ['approved' => false, 'reason' => 'blocked', 'attemptsLeft' => null, 'detail' => 'geo_policy'],
            $refuse(['approved' => false, 'reason' => 'blocked', 'blockedBy' => 'geo_policy'])
        );
        // The risk engine's own refusal names nothing.
        $this->assertSame(['approved' => false, 'reason' => 'blocked', 'attemptsLeft' => null], $refuse(['approved' => false, 'reason' => 'blocked']));
    }

    public function testAPasskeySignInSendsTheEvidenceAndAStepUpNamesItsCorrelationIdForThePush(): void
    {
        $tq = $this->tq();
        $credentialId = self::$api->passkey(self::USER);
        $first = $tq->webauthn->primaryOptions(self::USER);
        $signedIn = $tq->webauthn->primaryVerify($first['attemptId'], ['id' => $credentialId], '203.0.113.7', 'UA', 'dre_x', clientSignals: 'cs1');
        $this->assertSame([
            'attemptId' => $first['attemptId'], 'response' => ['id' => $credentialId], 'clientIp' => '203.0.113.7', 'userAgent' => 'UA',
            'clientSignals' => 'cs1', 'deviceRiskRequestId' => 'dre_x',
        ], self::$api->lastBody('/webauthn/authenticate/primary/verify'));
        $this->assertSame([true, self::USER, 'low', 'PKY-2QX'], [$signedIn['success'], $signedIn['externalUsername'], $signedIn['riskLevel'], $signedIn['caseCode']]);
        $this->assertArrayNotHasKey('correlationId', $signedIn);
        $this->assertSame('CONFIRMED', $tq->login->status($signedIn['requestId'])['status']);

        self::$api->opts(['passkeyStepUp' => true]);
        $autofill = $tq->webauthn->primaryOptions();
        $stepUp = $tq->webauthn->primaryVerify($autofill['attemptId'], ['id' => $credentialId]);
        $this->assertSame([false, true, 'medium'], [$stepUp['success'], $stepUp['requiresStepUp'], $stepUp['riskLevel']]);
        $this->assertSame(['number_match_requested'], array_column($stepUp['reasons'], 'code'));
        $tq->login->request($stepUp['externalUsername'], parentCorrelationId: $stepUp['correlationId']);
        $this->assertSame($stepUp['correlationId'], $this->lastRequest()['parentCorrelationId']);
        // An attempt is used once.
        $this->assertSame(400, $this->refusal(fn () => $tq->webauthn->primaryVerify($autofill['attemptId'], ['id' => $credentialId]))->getStatus());
    }

    public function testRecoveryStartSendsTheResetPagesEvidenceAndRefusesLikeASignIn(): void
    {
        foreach (['v1@acme.com', 'v2@acme.com'] as $v) {
            self::$api->link($v);
        }
        $tq = $this->tq();
        $started = $tq->recovery->start([
            'externalUsername' => self::USER, 'fallbackVouchers' => ['v1@acme.com', 'v2@acme.com'], 'deviceRiskRequestId' => '', 'context' => ['ticket' => 'T-1'],
        ]);
        $this->assertSame(
            ['externalUsername' => self::USER, 'fallbackVouchers' => ['v1@acme.com', 'v2@acme.com'], 'deviceRiskRequestId' => '', 'context' => ['ticket' => 'T-1']],
            self::$api->lastBody('/recovery/start')
        );
        $this->assertSame(['RCV-2QX', 'low', 'AWAITING_DEVICE'], [$started['caseCode'], $started['riskLevel'], $started['status']]);
        self::$api->opts(['riskUnavailable' => true]);
        $this->assertInstanceOf(TouchqueRiskUnavailableException::class, $this->refusal(fn () => $tq->recovery->start(['externalUsername' => self::USER])));
        self::$api->opts(['riskUnavailable' => null, 'actionDeny' => true]);
        $err = $this->refusal(fn () => $tq->recovery->start(['externalUsername' => self::USER]));
        $this->assertSame(['blocked', 'action'], [$err->getErrorCode(), $err->getReason()]);
    }
}
