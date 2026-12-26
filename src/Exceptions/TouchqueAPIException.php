<?php

namespace Touchque\Exceptions;

/** The API returned an error response (status >= 400). `getCode()` is the
 * HTTP status; `getData()` is the decoded JSON body. */
class TouchqueAPIException extends TouchqueException
{
    private ?string $requestId = null;

    /** HTTP status code (e.g. 404, 429, 423). Alias for `getCode()`. */
    public function getStatus(): int
    {
        return $this->getCode();
    }

    /** Machine-readable error code (e.g. "device_not_linked", "unknown_action"); see TouchqueErrorCodes. */
    public function getErrorCode(): ?string
    {
        return $this->getData()['code'] ?? null;
    }

    /**
     * Offline sign: why a code was not approved. With the error code `passkey_required` or
     * `blocked`: what lies behind it (`'action'`: one of your Touchque Actions, `'risk'`…).
     */
    public function getReason(): ?string
    {
        return $this->getData()['reason'] ?? null;
    }

    /** Offline sign: wrong codes left before the challenge locks. */
    public function getAttemptsLeft(): ?int
    {
        return $this->getData()['attemptsLeft'] ?? null;
    }

    /** Seconds to wait before retrying (429 / 423, 503 `risk_unavailable`). */
    public function getRetryAfter(): ?int
    {
        return $this->getData()['retryAfter'] ?? null;
    }

    /**
     * Whether the same call can succeed when tried again later: true only for
     * TouchqueRiskUnavailableException (503 `risk_unavailable`).
     */
    public function isRetryable(): bool
    {
        return false;
    }

    /**
     * The code to show the user ("Tell support: 7K2-P9Q-XMB"): a refusal's "Why?" case
     * code (`K7P-2QX`), or a 5xx answer's error code (9 characters, XXX-XXX-XXX); your team
     * opens it in the dashboard. Null when the answer has none.
     */
    public function getCaseCode(): ?string
    {
        $code = $this->getData()['caseCode'] ?? null;
        return is_string($code) ? $code : null;
    }

    /**
     * The call's `X-Request-Id` (Touchque's answer header, else the body's, else the one
     * sent): log it; your team can search it in the dashboard.
     */
    public function getRequestId(): ?string
    {
        return $this->requestId;
    }

    /** @internal Sets the call's X-Request-Id; returns this exception. */
    public function withRequestId(?string $requestId): self
    {
        $this->requestId = $requestId;
        return $this;
    }
}
