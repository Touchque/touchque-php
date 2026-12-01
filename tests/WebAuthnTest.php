<?php

namespace Touchque\Tests;

use PHPUnit\Framework\TestCase;
use Touchque\Http\HttpClient;
use Touchque\Resources\WebAuthn;

class WebAuthnTest extends TestCase
{
    private function http()
    {
        return $this->createMock(HttpClient::class);
    }

    public function testRegisterOptionsSendsDiscoverableOnlyWhenTrue(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(2))->method('post')->willReturnCallback(
            function ($path, $body) {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    $this->assertSame('/webauthn/register/options', $path);
                    $this->assertSame(['externalUsername' => 'a@b.com'], $body);
                } else {
                    $this->assertSame(['externalUsername' => 'a@b.com', 'discoverable' => true], $body);
                }
                return ['challenge' => 'c'];
            }
        );

        $wa = new WebAuthn($http);
        $wa->registerOptions('a@b.com');
        $wa->registerOptions('a@b.com', true);
    }

    public function testRegisterVerifySendsLabelOnlyWhenPresent(): void
    {
        $http = $this->http();
        $http->expects($this->once())->method('post')
            ->with('/webauthn/register/verify', [
                'externalUsername' => 'a@b.com',
                'response' => ['id' => 'x'],
                'label' => 'MacBook',
            ])
            ->willReturn(['verified' => true, 'credentialId' => 'cred_1']);

        $wa = new WebAuthn($http);
        $r = $wa->registerVerify('a@b.com', ['id' => 'x'], 'MacBook');
        $this->assertSame('cred_1', $r['credentialId']);
    }

    public function testAuthenticateOptionsAndVerify(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(2))->method('post')->willReturnCallback(
            function ($path, $body) {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    $this->assertSame('/webauthn/login/options', $path);
                    $this->assertSame(['requestId' => 'req_1'], $body);
                    return ['challenge' => 'c'];
                }
                $this->assertSame('/webauthn/login/verify', $path);
                $this->assertSame(['requestId' => 'req_1', 'response' => ['id' => 'a']], $body);
                return ['success' => true, 'message' => 'ok'];
            }
        );

        $wa = new WebAuthn($http);
        $wa->authenticateOptions('req_1');
        $wa->authenticateVerify('req_1', ['id' => 'a']);
    }

    public function testPrimaryOptionsAndVerify(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(2))->method('post')->willReturnCallback(
            function ($path, $body) {
                static $call = 0;
                $call++;
                if ($call === 1) {
                    $this->assertSame('/webauthn/authenticate/primary/options', $path);
                    return ['attemptId' => 'att_1', 'options' => []];
                }
                $this->assertSame('/webauthn/authenticate/primary/verify', $path);
                $this->assertSame(['attemptId' => 'att_1', 'response' => ['id' => 'a']], $body);
                return ['success' => false, 'requiresStepUp' => true, 'externalUsername' => 'a@b.com', 'riskScore' => 0.95];
            }
        );

        $wa = new WebAuthn($http);
        $this->assertSame('att_1', $wa->primaryOptions('a@b.com')['attemptId']);
        $this->assertTrue($wa->primaryVerify('att_1', ['id' => 'a'])['requiresStepUp']);
    }

    public function testPrimaryVerifySendsTheEndUserAndThePagesEvidenceOnlyWhenGiven(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(2))->method('post')->withConsecutive(
            ['/webauthn/authenticate/primary/verify', ['attemptId' => 'att_1', 'response' => ['id' => 'k1']]],
            ['/webauthn/authenticate/primary/verify', [
                'attemptId' => 'att_1', 'response' => ['id' => 'k1'], 'clientIp' => '203.0.113.7', 'userAgent' => 'UA',
                'deviceRiskRequestId' => '', 'context' => ['plan' => 'pro'],
            ]]
        )->willReturn(['success' => false, 'requiresStepUp' => true, 'correlationId' => 'pky-0001-abcd', 'riskLevel' => 'medium']);
        $wa = new WebAuthn($http);
        $wa->primaryVerify('att_1', ['id' => 'k1'], '', '', null, '', '', [], []);
        $r = $wa->primaryVerify('att_1', ['id' => 'k1'], '203.0.113.7', 'UA', '', context: ['plan' => 'pro']);
        $this->assertSame(['pky-0001-abcd', 'medium'], [$r['correlationId'], $r['riskLevel']]);
    }

    public function testPrimaryAvailabilitySaysWhetherPasskeySignInIsOn(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(3))->method('get')
            ->with('/webauthn/authenticate/primary/availability')
            ->willReturnOnConsecutiveCalls(
                ['enabled' => true, 'userVerification' => 'required'],
                ['enabled' => false, 'userVerification' => 'required'],
                []
            );
        $wa = new WebAuthn($http);
        $this->assertSame(['enabled' => true, 'userVerification' => 'required'], $wa->primaryAvailability());
        $this->assertSame(['enabled' => false, 'userVerification' => null], $wa->primaryAvailability());
        $this->assertSame(['enabled' => false, 'userVerification' => null], $wa->primaryAvailability());
    }

    public function testPrimaryOptionsWithoutUsernameIsForAnyPasskey(): void
    {
        $http = $this->http();
        $http->expects($this->exactly(2))->method('post')
            ->with('/webauthn/authenticate/primary/options', [])
            ->willReturn(['attemptId' => 'att_2', 'options' => []]);
        $wa = new WebAuthn($http);
        $this->assertSame('att_2', $wa->primaryOptions()['attemptId']);
        $this->assertSame('att_2', $wa->primaryOptions('')['attemptId']);
    }

    public function testListCredentialsPassesQueryParam(): void
    {
        $http = $this->http();
        $http->expects($this->once())->method('get')
            ->with('/webauthn/credentials', ['externalUsername' => 'a@b.com'])
            ->willReturn(['credentials' => [['id' => 'c1']]]);

        $wa = new WebAuthn($http);
        $this->assertSame('c1', $wa->listCredentials('a@b.com')['credentials'][0]['id']);
    }

    public function testDeleteCredentialUrlEncodesId(): void
    {
        $http = $this->http();
        $http->expects($this->once())->method('delete')
            ->with('/webauthn/credentials/cred%2F1%202')
            ->willReturn(['deleted' => true]);

        $wa = new WebAuthn($http);
        $this->assertTrue($wa->deleteCredential('cred/1 2')['deleted']);
    }
}
