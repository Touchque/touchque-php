<?php

namespace Touchque\Resources;

/**
 * @internal The end user's evidence that every assessing call sends the same way:
 * `login->request`, `risk->check`, the offline QR and code, passkey sign-in and recovery. The
 * resources use it; it is not part of the SDK's public API.
 */
final class RiskEvidence
{
    /** The longest Device risk identification Touchque reads (a `dre_` id is 26 characters). */
    public const DEVICE_RISK_REQUEST_ID_MAX = 64;

    private function __construct()
    {
    }

    /**
     * The page's Device risk identification as it goes to the API: whenever it is a string, `''`
     * included (the page should have carried one and did not: `device_identification_missing`),
     * cut to 64 characters. Anything else is left out (null): the page has no Device risk tag.
     *
     * @param mixed $value the `touchque_request_id` field or `X-Touchque-Device` header, as it came
     */
    public static function deviceRiskRequestId($value): ?string
    {
        if (!is_string($value)) {
            return null;
        }
        // Only valid UTF-8 goes out as JSON: a value that is not (never an identification) has its
        // stray bytes replaced, so a made-up field cannot fail the call.
        if (preg_match('//u', $value) !== 1) {
            $value = (string) json_decode((string) json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE));
        }
        // 64 characters, never a cut UTF-8 sequence.
        return preg_match('/^.{0,' . self::DEVICE_RISK_REQUEST_ID_MAX . '}/su', $value, $m) === 1 ? $m[0] : '';
    }

    /** Dates go out as ISO 8601; strings and epoch milliseconds as given. */
    public static function securityChangesBody(array $changes): array
    {
        $out = [];
        foreach ($changes as $kind => $at) {
            if ($at === null) {
                continue;
            }
            $out[$kind] = $at instanceof \DateTimeInterface ? $at->format(\DateTimeInterface::ATOM) : $at;
        }
        return $out;
    }

    /**
     * The evidence fields of a request body, each only when given: `clientSignals`, `deviceRisk`,
     * `deviceRiskRequestId` (see deviceRiskRequestId()), `context` and `securityChanges`.
     */
    public static function body(
        ?string $deviceRiskRequestId,
        ?string $deviceRisk,
        ?string $clientSignals,
        ?array $securityChanges,
        ?array $context
    ): array {
        $out = [];
        if ($clientSignals !== null && $clientSignals !== '') {
            $out['clientSignals'] = $clientSignals;
        }
        if ($deviceRisk !== null && $deviceRisk !== '') {
            $out['deviceRisk'] = $deviceRisk;
        }
        $identification = self::deviceRiskRequestId($deviceRiskRequestId);
        if ($identification !== null) {
            $out['deviceRiskRequestId'] = $identification;
        }
        if ($context !== null && count($context) > 0) {
            $out['context'] = $context;
        }
        if ($securityChanges !== null && count($securityChanges) > 0) {
            $out['securityChanges'] = self::securityChangesBody($securityChanges);
        }
        return $out;
    }
}
