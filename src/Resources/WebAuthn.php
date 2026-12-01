<?php

namespace Touchque\Resources;

use Touchque\Http\HttpClient;

/**
 * WebAuthn / FIDO2 (passkey) — a phishing-resistant approval path alongside the
 * push + device flow (`Login::verify`).
 *
 * Server-to-server, like every other resource here: the passkey ceremony runs
 * in the browser (`navigator.credentials.create()` / `.get()`, or
 * `@touchque/web`); your backend collects that JSON and relays it through these
 * methods. There is no client-side ceremony in this SDK.
 */
class WebAuthn
{
    private HttpClient $http;

    public function __construct(HttpClient $http)
    {
        $this->http = $http;
    }

    // ── registration ──────────────────────────────────────────────────────
    /**
     * Step 1: options for `navigator.credentials.create()`.
     * `$discoverable = true` registers a resident credential (forced UV) — the
     * shape a passwordless-primary login authenticates against.
     */
    public function registerOptions(string $externalUsername, bool $discoverable = false, ?string $approvalRequestId = null): array
    {
        $body = ['externalUsername' => $externalUsername];
        if ($discoverable) {
            $body['discoverable'] = true;
        }
        // Required when the user has a linked phone (403 enrollment_approval_required
        // otherwise): a PASSKEY_ENROLL request the user approved on the phone, at most
        // 10 minutes old, used once. The relay's /passkey/register/options runs it for you.
        if ($approvalRequestId !== null && $approvalRequestId !== '') {
            $body['approvalRequestId'] = $approvalRequestId;
        }
        return $this->http->post('/webauthn/register/options', $body);
    }

    /**
     * Step 2: verify the browser's registration response. Returns
     * `{ verified, credentialId }`.
     */
    public function registerVerify(string $externalUsername, array $response, ?string $label = null): array
    {
        $body = ['externalUsername' => $externalUsername, 'response' => $response];
        if ($label !== null) {
            $body['label'] = $label;
        }
        return $this->http->post('/webauthn/register/verify', $body);
    }

    // ── second-factor authentication (against a pending LoginRequest) ──────
    /** Step 1: options for `navigator.credentials.get()`, scoped to `$requestId`. */
    public function authenticateOptions(string $requestId): array
    {
        return $this->http->post('/webauthn/login/options', ['requestId' => $requestId]);
    }

    /** Step 2: verify the assertion — approves the LoginRequest. Returns `{ success, message }`. */
    public function authenticateVerify(string $requestId, array $response): array
    {
        return $this->http->post('/webauthn/login/verify', ['requestId' => $requestId, 'response' => $response]);
    }

    // ── passwordless-primary login ────────────────────────────────────────
    /**
     * Whether passkey sign-in (`TenantPolicy.passwordlessLoginEnabled`) is on
     * for your workspace. Ask before your sign-in page shows its passkey
     * button and passkey autofill: when it is off, `primaryOptions` answers
     * 403 `passwordless_login_disabled`. Read-only.
     * Returns `['enabled' => bool, 'userVerification' => 'required'|'preferred'|null]`.
     */
    public function primaryAvailability(): array
    {
        $raw = $this->http->get('/webauthn/authenticate/primary/availability');
        $enabled = is_array($raw) && ($raw['enabled'] ?? null) === true;
        $uv = is_array($raw) ? ($raw['userVerification'] ?? null) : null;
        return ['enabled' => $enabled, 'userVerification' => $enabled && in_array($uv, ['required', 'preferred'], true) ? $uv : null];
    }

    /**
     * Step 1 of a passwordless-primary login. Requires
     * `TenantPolicy.passwordlessLoginEnabled`. A 404 `no_passkey_registered`
     * means the user has no passkey — fall back to password login.
     * Without `$externalUsername` the options accept any passkey of your site
     * (passkey autofill, where nobody has typed an email yet), and
     * `primaryVerify` names the user the passkey belongs to.
     * Returns `{ attemptId, options }`.
     */
    public function primaryOptions(?string $externalUsername = null): array
    {
        $body = $externalUsername !== null && $externalUsername !== '' ? ['externalUsername' => $externalUsername] : [];
        return $this->http->post('/webauthn/authenticate/primary/options', $body);
    }

    /**
     * Step 2 of a passwordless-primary login. On `success = true` the returned
     * `requestId` is a CONFIRMED LoginRequest. On `success = false` with
     * `requiresStepUp = true`, start the normal `Login::request` flow instead,
     * with the answer's `correlationId` as its `$parentCorrelationId`.
     *
     * Pass the end user's `$clientIp` and `$userAgent`, and what the page sent
     * (`$deviceRiskRequestId`, `$clientSignals`…), as you would to
     * `Login::request`. Both answers carry `externalUsername`, `riskLevel` (how
     * risky the risk engine found the sign-in), `caseCode` and, for a step-up,
     * `reasons`; `riskScore` is a capped sum of the risk flags' weights, not a
     * probability: compare `riskLevel`. A 503 `risk_unavailable` throws
     * TouchqueRiskUnavailableException.
     *
     *     $r = $tq->webauthn->primaryVerify($attemptId, $response, $ip, $ua, $_POST['touchque_request_id'] ?? null);
     *     if (!empty($r['requiresStepUp'])) {
     *         $tq->login->request($r['externalUsername'], 'LOGIN', parentCorrelationId: $r['correlationId'] ?? null);
     *     }
     */
    public function primaryVerify(
        string $attemptId,
        array $response,
        ?string $clientIp = null,
        ?string $userAgent = null,
        ?string $deviceRiskRequestId = null,
        ?string $deviceRisk = null,
        ?string $clientSignals = null,
        ?array $securityChanges = null,
        ?array $context = null
    ): array {
        $body = ['attemptId' => $attemptId, 'response' => $response];
        if ($clientIp !== null && $clientIp !== '') {
            $body['clientIp'] = $clientIp;
        }
        if ($userAgent !== null && $userAgent !== '') {
            $body['userAgent'] = $userAgent;
        }
        $body += RiskEvidence::body($deviceRiskRequestId, $deviceRisk, $clientSignals, $securityChanges, $context);
        return $this->http->post('/webauthn/authenticate/primary/verify', $body);
    }

    // ── credential management ────────────────────────────────────────────
    /** List a user's registered credentials (metadata only, no key material). */
    public function listCredentials(string $externalUsername): array
    {
        return $this->http->get('/webauthn/credentials', ['externalUsername' => $externalUsername]);
    }

    /**
     * Remove a registered credential. Pass `$externalUsername` to scope the
     * deletion to that user (recommended: without it, any credential id
     * your API key can reach is deletable). Returns `{ deleted: bool }`.
     */
    public function deleteCredential(string $credentialRecordId, ?string $externalUsername = null): array
    {
        $path = '/webauthn/credentials/' . rawurlencode($credentialRecordId);
        if ($externalUsername !== null) {
            $path .= '?externalUsername=' . rawurlencode($externalUsername);
        }
        return $this->http->delete($path);
    }
}
