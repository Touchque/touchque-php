<?php

namespace Touchque\Exceptions;

/**
 * Touchque's risk check could not answer and your workspace's "When the risk check cannot
 * answer" setting (`riskCheckUnavailable`: refuse, or refuse for critical actions) refuses this
 * sign-in (HTTP 503 `risk_unavailable`). Nothing was sent to the phone. Retryable: try again after
 * `getRetryAfter()` seconds; show `getCaseCode()` if it keeps happening. A TouchqueAPIException,
 * so existing `catch` blocks still see it.
 */
class TouchqueRiskUnavailableException extends TouchqueAPIException
{
    /** Seconds to wait before trying again: the API's `retryAfter`, else 30. */
    public function getRetryAfter(): int
    {
        $wait = $this->getData()['retryAfter'] ?? null;
        return is_int($wait) && $wait > 0 ? $wait : 30;
    }

    /** Always true: the same call can succeed once the risk check answers again. */
    public function isRetryable(): bool
    {
        return true;
    }
}
