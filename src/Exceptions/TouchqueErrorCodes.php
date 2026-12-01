<?php

namespace Touchque\Exceptions;

/**
 * `code` values of refusals a risk-aware integration branches on
 * (`TouchqueAPIException::getErrorCode()`, and the `reason` of an offline code that was not
 * approved). Others exist: treat a code you do not know as a refusal. New codes are added in
 * minor versions.
 */
final class TouchqueErrorCodes
{
    /**
     * 503: Touchque's risk check could not answer and your workspace's setting for that
     * (`riskCheckUnavailable`) refuses this sign-in. Retryable: TouchqueRiskUnavailableException.
     */
    public const RISK_UNAVAILABLE = 'risk_unavailable';
    /** 403: your workspace accepts only a phone that proved it runs the genuine app (attestation) here. */
    public const PHONE_NOT_ATTESTED = 'phone_not_attested';
    /** 403: only a passkey may approve this; `reason` `'action'` (one of your Touchque Actions) or `'risk'` (the risk check). */
    public const PASSKEY_REQUIRED = 'passkey_required';
    /** 403: refused; `reason` says by what: `'action'` (one of your Touchque Actions), `'risk'`, `'geo_policy'`, `'access_policy'`, `'provisional'`… */
    public const BLOCKED = 'blocked';
    /** 400: `requestedBy` is for Touchque's own platform only; this SDK never sends it. */
    public const REQUESTED_BY_NOT_ALLOWED = 'requested_by_not_allowed';

    private function __construct()
    {
    }
}
