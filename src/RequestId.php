<?php

namespace Touchque;

/** The `X-Request-Id` every API call carries: the caller's own, or a generated `rq_` id. */
final class RequestId
{
    /** The header Touchque reads and answers with. */
    public const HEADER = 'X-Request-Id';

    private const ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

    /** True when Touchque keeps $id as sent: 1-64 of `A-Z a-z 0-9 . _ -`. */
    public static function isValid($id): bool
    {
        return is_string($id) && preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $id) === 1;
    }

    /** A new id: `rq_` and 16 random lowercase base32 characters. */
    public static function generate(): string
    {
        $bytes = random_bytes(16);
        $out = 'rq_';
        for ($i = 0; $i < 16; $i++) {
            $out .= self::ALPHABET[ord($bytes[$i]) & 31];
        }
        return $out;
    }

    /**
     * The id Touchque answered with: the response header, else (on a 5xx only) the body's
     * `requestId`, else the one sent. A 4xx body's `requestId` is an approval request's id.
     */
    public static function answered(string $headerText, $body, string $sent, int $status = 500): string
    {
        if (preg_match('/^X-Request-Id:[ \t]*([^\r\n]+)/mi', $headerText, $m) && trim($m[1]) !== '') {
            return trim($m[1]);
        }
        if ($status >= 500 && is_array($body) && isset($body['requestId']) && is_string($body['requestId']) && $body['requestId'] !== '') {
            return $body['requestId'];
        }
        return $sent;
    }
}
