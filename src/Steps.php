<?php

namespace Touchque;

use Touchque\Exceptions\TouchqueAPIException;
use Touchque\Exceptions\TouchqueConfigException;
use Touchque\Exceptions\TouchqueException;

/**
 * The headless step-up flow shared by every integration (Laravel, or your
 * own framework): start -> show the step in YOUR UI -> check -> complete
 * exactly once.
 *
 * A "step" is a plain associative array, safe to `json_encode`: what state
 * the approval is in and whatever the user has to see (the matching number,
 * the enrollment QR code, the offline QR code). It never contains API secrets.
 *
 * States: waiting | approved | rejected | expired | enroll | passkey_required
 *         | offline | blocked | frozen | rate_limited
 */
class Steps
{
    /** Same normalization the API does: a map or a list of {label, value} -> [{label, value}] strings. */
    public static function normalizeDetails(?array $details): array
    {
        if (empty($details)) {
            return [];
        }
        $isList = self::isList($details);
        $pairs = [];
        if ($isList) {
            foreach ($details as $d) {
                $pairs[] = [(string)$d['label'], (string)$d['value']];
            }
        } else {
            foreach ($details as $label => $value) {
                $pairs[] = [(string)$label, (string)$value];
            }
        }
        return array_map(
            fn ($p) => ['label' => trim($p[0]), 'value' => trim($p[1])],
            $pairs
        );
    }

    /** array_is_list() polyfill (this SDK supports PHP 7.4+). */
    private static function isList(array $arr): bool
    {
        if ($arr === []) {
            return true;
        }
        return array_keys($arr) === range(0, count($arr) - 1);
    }

    public static function detailsDigest(?array $details): string
    {
        $pairs = self::normalizeDetails($details);
        if (empty($pairs)) {
            return '';
        }
        $canonical = implode("\x1e", array_map(fn ($p) => $p['label'] . "\x1f" . $p['value'], $pairs));
        return hash('sha256', $canonical);
    }

    /**
     * Starts an approval for `$action` — never waits.
     *
     * A user with no phone linked gets the linking QR (`enroll`); with
     * `$enroll = false` they get `['state' => 'enroll', 'reason' => 'enrollment_off']`.
     * `$ip` and `$userAgent` go with the push, and with the request for that QR: the
     * phone shows where it was asked for before it links.
     *
     * `$browserProof` (silent sign-ins): the browser's device-bound key proof
     * (`X-Touchque-Browser`), passed through untouched. Once the user approves,
     * Touchque knows this browser.
     *
     * `$deviceRiskRequestId`: the page's Device risk identification, as it came
     * (`touchque_request_id` or `X-Touchque-Device`): sent whenever it is a string
     * (`''` says the page should have carried one and did not), cut to 64
     * characters. `$parentCorrelationId`: the silent check (or passkey step-up)
     * this push follows: its `correlationId`. `$passkeyCapable`: your page can run
     * the passkey step (`state: 'passkey_required'`) for this request.
     *
     * Throws `TouchqueRiskUnavailableException` (`isRetryable()`, `getRetryAfter()`,
     * `getCaseCode()`) when the risk check gave no verdict and the workspace refuses
     * then; the guards answer it as 503 `unavailable` with `retryAfter`.
     */
    public static function start(
        Touchque $client,
        string $action,
        string $user,
        ?array $details = null,
        ?string $referenceId = null,
        ?string $ip = null,
        ?string $userAgent = null,
        bool $enroll = true,
        ?string $browserProof = null,
        ?array $context = null,
        ?string $deviceRiskRequestId = null,
        ?string $parentCorrelationId = null,
        bool $passkeyCapable = false
    ): array {
        if ($user === '') {
            throw new TouchqueConfigException('start() needs the user id');
        }
        $norm = self::normalizeDetails($details);
        try {
            $res = $client->login->request(
                $user, $action, $referenceId, $ip, $userAgent, false, false, $norm ?: null, $browserProof, $context,
                null, null, null, null, null, null, null, null, $deviceRiskRequestId, null, $parentCorrelationId, $passkeyCapable
            );
            $canary = isset($res['canary']['url']) && is_string($res['canary']['url']) ? ['url' => $res['canary']['url']] : null;
            $why = self::why($res);
            if (!empty($res['requiresPasskey'])) {
                $step = ['state' => 'passkey_required', 'requestId' => $res['requestId'] ?? null,
                    'expiresAt' => $res['expiresAt'] ?? null, 'details' => $norm ?: null] + $why;
                if ($canary) {
                    $step['canary'] = $canary;
                }
                return $step;
            }
            $step = [
                'state' => 'waiting', 'requestId' => $res['requestId'] ?? null, 'number' => $res['challengeCode'] ?? null,
                'expiresAt' => $res['expiresAt'] ?? null, 'details' => $norm ?: null,
            ] + $why;
            if (!empty($res['telemetryToken'])) {
                // Only when the workspace collects behavioural signals: lets the browser post
                // them for this one request (@touchque/web does it when given `telemetry`).
                $step['telemetryToken'] = $res['telemetryToken'];
            }
            if ($canary) {
                // Mirror Alarm: the page showing this step loads the canary (@touchque/web does it), so a
                // phishing proxy in front of your site gets the approval refused. Only on this first step.
                $step['canary'] = $canary;
            }
            return $step;
        } catch (TouchqueAPIException $err) {
            $code = $err->getErrorCode() ?? ($err->getData()['error'] ?? null);
            $why = $err->getCaseCode() !== null ? ['caseCode' => $err->getCaseCode()] : [];
            if ($err->getStatus() === 404 && ($code === 'device_not_linked' || stripos($err->getMessage(), 'linked device') !== false)) {
                if (!$enroll) {
                    // No phone, and this guard may not show the linking QR: final, a page stops polling.
                    return ['state' => 'enroll', 'reason' => 'enrollment_off'];
                }
                return self::enrollStep($client, $user, $ip, $userAgent);
            }
            if ($err->getStatus() === 423) {
                return ['state' => 'frozen', 'retryAfter' => $err->getRetryAfter()] + $why;
            }
            if ($err->getStatus() === 429) {
                return ['state' => 'rate_limited', 'retryAfter' => $err->getRetryAfter()] + $why;
            }
            if ($err->getStatus() === 400 && ($code === 'unknown_action' || stripos($err->getMessage(), 'invalid action type') !== false)) {
                throw new TouchqueConfigException(
                    "Unknown action \"$action\". Create it once with \$client->actionTypes->define('$action') "
                    . 'or in the Dashboard (Action Types).'
                );
            }
            if ($err->getStatus() === 403) {
                $reason = ($code === 'blocked' ? $err->getReason() : null)
                    ?? ($code === 'passkey_not_registered' || ($err->getData()['error'] ?? null) === 'phishing_resistant_required' ? 'passkey_not_registered' : null)
                    ?? ($code === 'action_disabled' ? 'action_disabled' : null)
                    ?? $code ?? 'blocked';
                return ['state' => 'blocked', 'reason' => $reason] + $why;
            }
            throw $err;
        }
    }

    /**
     * First-time linking. Never unlinks a phone: a secret is only re-issued when the account is confirmed NOT linked.
     * The browser's IP and User-Agent go with the secret, as with the push.
     */
    private static function enrollStep(Touchque $client, string $user, ?string $ip, ?string $userAgent): array
    {
        try {
            return self::enrollQr($client->auth->generateSecret($user, $ip, $userAgent));
        } catch (TouchqueAPIException $err) {
            if ($err->getStatus() !== 409) {
                throw $err;
            }
            $current = null;
            try {
                $current = $client->auth->getUser($user);
            } catch (TouchqueAPIException $e) {
                // unknown user: fall through to reset below
            }
            if ($current && (!empty($current['used']) || !empty($current['deviceId']))) {
                return ['state' => 'enroll', 'reason' => 'already_linked'];
            }
            return self::enrollQr($client->auth->resetSecret($user, $ip, $userAgent));
        }
    }

    /**
     * The enroll step for a new linking QR. `expiresAt` is when the QR stops working: the API's
     * `expiresAt` when it is an ISO 8601 date-time, else now + its `ttlMs`, else null.
     */
    private static function enrollQr(array $res): array
    {
        $expiresAt = null;
        if (self::isoMs($res['expiresAt'] ?? null) !== null) {
            $expiresAt = $res['expiresAt'];
        } elseif (is_numeric($res['ttlMs'] ?? null) && $res['ttlMs'] > 0) {
            $expiresAt = self::isoOf((int)(microtime(true) * 1000) + (int)$res['ttlMs']);
        }
        return ['state' => 'enroll', 'enroll' => [
            'qrCodeDataUrl' => $res['qrCodeDataUrl'] ?? null, 'recoveryCodes' => $res['recoveryCodes'] ?? null,
            'expiresAt' => $expiresAt,
        ]];
    }

    /** @internal Milliseconds since the epoch of an ISO 8601 date-time with a zone (`2026-11-12T10:05:00.000Z`), or null. */
    public static function isoMs($value): ?int
    {
        if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/i', $value)) {
            return null;
        }
        try {
            return (int)(new \DateTimeImmutable($value))->format('Uv');
        } catch (\Exception $e) {
            return null;
        }
    }

    /** @internal Milliseconds since the epoch as ISO 8601 in UTC, like JavaScript's toISOString(). */
    public static function isoOf(int $ms): string
    {
        return gmdate('Y-m-d\TH:i:s', intdiv($ms, 1000)) . sprintf('.%03dZ', $ms % 1000);
    }

    /**
     * "Why?": the case code (`K7P-2QX`) and plain reasons of a login request's
     * answer, for its step. Both are safe for the browser: show the code with the
     * step ("Tell your support team: K7P-2QX").
     */
    private static function why(array $res): array
    {
        $out = [];
        if (isset($res['caseCode']) && is_string($res['caseCode']) && $res['caseCode'] !== '') {
            $out['caseCode'] = $res['caseCode'];
        }
        $reasons = [];
        foreach (is_array($res['reasons'] ?? null) ? $res['reasons'] : [] as $r) {
            if (is_array($r) && isset($r['code']) && is_string($r['code'])) {
                $reasons[] = ['code' => $r['code'], 'text' => isset($r['text']) && is_string($r['text']) ? $r['text'] : ''];
            }
        }
        if ($reasons) {
            $out['reasons'] = $reasons;
        }
        return $out;
    }

    private const STATE_MAP = ['PENDING' => 'waiting', 'CONFIRMED' => 'approved', 'REJECTED' => 'rejected', 'EXPIRED' => 'expired'];

    /**
     * Current state of a started approval. While it waits (`waiting`,
     * `passkey_required`) the step has the request's live `expiresAt` when
     * Touchque sends it: a switch to a passkey during a call extends it.
     */
    public static function check(Touchque $client, string $requestId): array
    {
        $s = $client->login->status($requestId);
        $state = ($s['status'] === 'PENDING' && !empty($s['requiresPasskey']))
            ? 'passkey_required' : (self::STATE_MAP[$s['status']] ?? 'waiting');
        $step = ['state' => $state, 'requestId' => $requestId];
        if ($state === 'approved' && !empty($s['assurance'])) {
            $step['assurance'] = $s['assurance'];
        }
        if (($state === 'waiting' || $state === 'passkey_required') && self::isoMs($s['expiresAt'] ?? null) !== null) {
            $step['expiresAt'] = $s['expiresAt'];
        }
        return $step;
    }

    /**
     * Uses an approved request exactly once and checks it is for THIS user,
     * action and transaction. Throws TouchqueException if it was already
     * used, not approved, or approved for something else.
     */
    public static function complete(
        Touchque $client,
        string $requestId,
        string $user,
        string $action,
        ?array $details = null,
        ?string $referenceId = null
    ): array {
        $res = $client->login->consume($requestId);
        $sameUser = strtolower((string)($res['externalUsername'] ?? '')) === strtolower($user);
        $sameDetails = self::detailsDigest($details) === self::detailsDigest($res['details'] ?? []);
        $sameRef = ($res['referenceId'] ?? null) === ($referenceId ?? null);
        if (!$sameUser || ($res['type'] ?? null) !== $action || !$sameDetails || !$sameRef) {
            throw new TouchqueException('Touchque: this approval is for a different user, action or transaction.');
        }
        $approval = [
            'requestId' => $requestId,
            'user' => $res['externalUsername'] ?? null,
            'action' => $res['type'] ?? null,
            'assurance' => $res['assurance'] ?? null,
            'confirmedVia' => $res['confirmedVia'] ?? null,
            'approvalProof' => $res['approvalProof'] ?? null,
        ];
        if (array_key_exists('provisional', $res)) {
            // Vishing Shield: approved during a call. Let the user in, but treat the session as limited:
            // critical actions are refused until APPROVAL_RECONFIRMED, and APPROVAL_REVOKED means end it.
            $approval += [
                'provisional' => !empty($res['provisional']), 'revoked' => !empty($res['revoked']),
                'revokeReason' => $res['revokeReason'] ?? null, 'reconfirmedAt' => $res['reconfirmedAt'] ?? null,
            ];
        }
        return $approval;
    }

    // ── Guard token ──────────────────────────────────────────────────────
    // The browser echoes this back while it waits. It is signed with a key
    // derived from the API secret and binds the approval to one user, action
    // and transaction, so it cannot be replayed for another user, amount or route.

    private static function tokenKey(string $apiSecret): string
    {
        return hash_hmac('sha256', 'touchque-guard-token-v1', $apiSecret, true);
    }

    private static function b64u(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function fromB64u(string $s): string
    {
        $padded = $s . str_repeat('=', (4 - strlen($s) % 4) % 4);
        return (string)base64_decode(strtr($padded, '-_', '+/'));
    }

    public static function signGuardToken(string $apiSecret, array $claims): string
    {
        $body = self::b64u(json_encode($claims));
        $mac = self::b64u(hash_hmac('sha256', $body, self::tokenKey($apiSecret), true));
        return "v1.$body.$mac";
    }

    public static function verifyGuardToken(string $apiSecret, ?string $token): ?array
    {
        if ($token === null || strlen($token) > 4096) {
            return null;
        }
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] !== 'v1') {
            return null;
        }
        [, $body, $mac] = $parts;
        $expected = self::b64u(hash_hmac('sha256', $body, self::tokenKey($apiSecret), true));
        if (!hash_equals($expected, $mac)) {
            return null;
        }
        $claims = json_decode(self::fromB64u($body), true);
        if (!is_array($claims) || !isset($claims['exp']) || $claims['exp'] < (microtime(true) * 1000)) {
            return null;
        }
        return $claims;
    }
}
