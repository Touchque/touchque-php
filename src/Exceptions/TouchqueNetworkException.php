<?php

namespace Touchque\Exceptions;

/** The request never reached the API (DNS, connection, timeout). */
class TouchqueNetworkException extends TouchqueException
{
    /** The `X-Request-Id` the SDK sent, when known: log it. */
    public function getRequestId(): ?string
    {
        $id = $this->getData()['requestId'] ?? null;
        return is_string($id) ? $id : null;
    }
}
