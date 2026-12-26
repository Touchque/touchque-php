# touchque-authenticator/php-sdk

The official PHP server SDK for [Touchque](https://touchque.com) — biometric push
2FA, passkeys, and offline approval codes, added to any backend with one
middleware line per route. Laravel adapter included.

[![Packagist](https://img.shields.io/packagist/v/touchque-authenticator/php-sdk.svg)](https://packagist.org/packages/touchque-authenticator/php-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

📘 Full docs: **[support.touchque.com](https://support.touchque.com)**

## Install

```bash
composer require touchque-authenticator/php-sdk
```

## Setup

Get an API key and secret from your [Touchque Dashboard](https://dashboard.touchque.com):

```bash
TQ_API_KEY=tq_auth_your_key
TQ_API_SECRET=your_api_secret
```

`new Touchque()` with no arguments reads these from the environment.

## Quick start (Laravel)

```php
// bootstrap/app.php (Laravel 11+)
$middleware->alias(['touchque' => \Touchque\Laravel\TouchqueMiddleware::class]);

// a service provider (optional: for your own Config, a logger or a base URL)
$this->app->singleton(\Touchque\Touchque::class, fn () => new \Touchque\Touchque());
```

The middleware takes its client from its constructor (`new TouchqueMiddleware($tq)`), else from Laravel's
container on the first request: a contextual binding (`$app->when(TouchqueMiddleware::class)->needs(Touchque::class)`),
your binding, or one built from `TQ_API_KEY` / `TQ_API_SECRET`. It ignores `Guard::setDefaultClient()` (that is
for `Guard::run(null, …)`), so a test binds its client in the container before the request:
`$this->app->instance(\Touchque\Touchque::class, new \Touchque\Touchque(new \Touchque\Config('tq_test_key', 'test_secret', $fakeApiUrl)));`.

```php
// routes/api.php
Route::post('/transfer', [TransferController::class, 'store'])
    ->middleware('touchque:SEND_MONEY');
```

Until the user approves on their phone, this answers
**`202 {"touchque": step, "token": "..."}`** instead of running your
controller. Your frontend renders `step` in its own UI (a matching number, or
a QR code the first time the user links the app) and sends the same request
again with header `X-Touchque-Token: <token>` — see
[`@touchque/web`](https://www.npmjs.com/package/@touchque/web), which does
this loop for you in the browser. Once approved, the retried request reaches
your controller exactly once, with `$request->attributes->get('touchque')`
set to the approval.

A frontend of your own: while the first-time QR is up, polls answer `{"state": "enroll", "expiresAt": ...}`
without `enroll`, so keep showing the QR you have. About 15 s before it expires a new QR comes with
`enroll.qrCodeDataUrl` and new recovery codes: the old QR and the old codes stop working. The other states
are listed under [Guard inside your handler](#guard-inside-your-handler).

The signed-in user comes from Laravel's own auth (`$request->user()`). For a
login route (no signed-in user yet), extend `TouchqueMiddleware` and override
`resolveUser()` to return whoever just passed your password step.

**A missing key.** Without `TQ_API_KEY` / `TQ_API_SECRET` nothing throws, at boot or on a request.
A guarded route answers **500** with `Cache-Control: no-store` and the body
`{"touchque":{"state":"blocked","reason":"misconfigured"},"error":{"code":"misconfigured","message":"Two-factor approval is not configured correctly."}}`
(401 `unauthenticated` when nobody is signed in), and your controller never runs. The middleware
logs it once, through Laravel's logger: `[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes
guarded by Touchque answer 500 misconfigured.` A 500 rather than a 503: it is a deploy mistake for your
monitoring to catch, not an outage to retry. `@touchque/web` shows "Approvals are not set up correctly
on this site." `Guard::run(null, …)` in your own handler answers the same.

**Refusal headers.** Every answer of 400 and above carries `X-Touchque-State: <state>`, plus
`X-Touchque-Reason: <reason>` when the step has one; `@touchque/web` 2.1.0 reads the step from them when
the body has no `touchque` key. A frontend on another origin must list them in
`Access-Control-Expose-Headers`.

### Your own error shape (`errorBody`)

Refusals (403, 408, 423, 429) answer `{"touchque": step, "token": "..."}`; the guard's own errors (401,
500, 503) answer `{"touchque": step, "error": {"code", "message"}}`. To answer in your API's own error
shape, give the middleware an `errorBody` callable when you bind it (or set `$this->errorBody` in your
subclass's constructor):

```php
// a service provider
use Touchque\Laravel\TouchqueMiddleware;

$this->app->bind(TouchqueMiddleware::class, fn () => new TouchqueMiddleware(null, [
    'errorBody' => fn (array $r) => ['message' => $r['message'], 'code' => $r['code']],
]));
```

It is called for every answer of 400 and above (401, 403, 408, 423, 429, 500, 503), never for a 202
step or an approval, with the refusal:

- `status`;
- `code`: the error's code, else the step's `reason`, else its `state`;
- `message`: the error's message, else by state: "The approval was rejected.", "The approval expired.
  Try again.", "Too many rejected approvals. Try again later." (`frozen`), "Too many attempts. Try again
  later." (`rate_limited`), "The approval was refused." (anything else);
- `touchque`: the step as it would be sent.

What the result encodes to, the way `JsonResponse` encodes it, decides. A JSON object (an array with
string keys, an object, a `JsonSerializable`, an `Arrayable` or `Jsonable` such as a Collection) is sent
with `touchque` set to the step, replacing yours, so `@touchque/web` still sees the state: 403
`{"message":"The approval was rejected.","code":"rejected","touchque":{"state":"rejected",...}}`. No
`token` is added. Anything else (a string, a number, a list, `null`) is sent as it is. The callable gets a
copy of the step. The status and the headers stay the same (JSON, `Cache-Control: no-store`,
`Retry-After`, `X-Touchque-State`). A callable that throws, or a result that cannot be encoded, is logged
(`[Touchque] errorBody failed: <message>`) and the default body is sent.

## Action types

`'SEND_MONEY'` above is an action type: one kind of approval, with the title the phone shows and
whether it is critical. Define each one once, in the dashboard (**Developers → Action types**)
or from code:

```php
$tq->actionTypes->define('SEND_MONEY', 'Send money', null, true);   // type, name, description, critical

// With a category, which groups the dashboard's action type statistics:
$tq->actionTypes->define('SEND_MONEY', 'Send money', null, true, null, 'transfer');
```

`category` is one of `ActionTypes::CATEGORIES`: `sign_in`, `payment`, `transfer`, `account`,
`security`, `data_access`, `admin`, `other` (any case; Touchque stores it lower-case). Left out, the
call keeps the category the dashboard has; `null` clears it; any other value is refused with a
`TouchqueAPIException` (400 `invalid_request`, `getData()['field']` is `'category'`). `list()`
returns each type's `category` (null when it has none). A request still names only its action type.

The guard refuses what is not ready. A name that is not defined is a setup error
(`TouchqueConfigException`, "Unknown action …"): the guard answers 500 with `reason: 'misconfigured'`. A type
turned off in the dashboard answers 403 with `reason: 'action_disabled'`, which stops that kind of
approval at once, without a deploy.

## Guard inside your handler

When your own checks come first (the balance, who owns the account), run the guard in your handler,
after them, with `Guard::run()`: the middleware's two-phase contract, for Laravel or any framework.

```php
use Touchque\Guard;

// Your checks first, on every request (each poll comes back through them).
if ($account->ownerEmail !== $user || $account->balance < $amount) {
    return json(['error' => 'not_allowed'], 403);
}

$in = Guard::inputFromHeaders(fn (string $name) => $request->header($name)); // any case-insensitive getter
$result = Guard::run(
    null, // the default client: yours (setDefaultClient), your Laravel binding, or TQ_API_KEY / TQ_API_SECRET
    $user, 'SEND_MONEY',
    ['Amount' => "$amount EUR", 'To' => $account->iban], // shown on the phone, bound to the approval
    null, $clientIp, $userAgent,
    $in['token'], $in['offline'], $in['code'], $in['codeType']
);

if (isset($result['approved'])) {
    $transfers->send($account, $amount); // approved: runs once
    return json(['sent' => true], 200);
}

// Not approved (yet): the status, headers and body the middleware sends for the same result.
$answer = Guard::response($result);
return json($answer['body'], $answer['status'], $answer['headers']); // your framework's JSON response
```

- **The client.** `null` is `Guard::defaultClient()`: the client you gave `Guard::setDefaultClient()`,
  else your Laravel binding of `Touchque` (`$app->bind/singleton(Touchque::class, ...)`, resolved on each
  request; a contextual binding for `TouchqueMiddleware` is not used), else one built from `TQ_API_KEY` /
  `TQ_API_SECRET` (and `TQ_API_URL`) on the first request that needs it and kept once built. So nothing
  throws at startup. While none can be built the answer is 500 `misconfigured` (401 `unauthenticated`
  without a user), logged once (through Laravel's logger in a Laravel app), and the next request tries
  again. `Guard::isStatusPoll()` takes `null` the same way.
- **Your own client for `null`** (your `Config`: a logger, a base URL): call
  `Guard::setDefaultClient(new Touchque(new Config(null, null, null, 10000, $logger)))` once at startup;
  `Guard::setDefaultClient(null)` forgets it: the next call uses your Laravel binding of `Touchque`, else
  builds from the environment.
  To fail fast at startup instead of answering 500, call `Guard::defaultClient()` there: it throws
  `TouchqueConfigException` naming what is missing.
- **202** `{"touchque": step, "token": "..."}`: show the step and send the same request again with
  `X-Touchque-Token: <token>` until it is approved (`@touchque/web` does this loop). While it waits
  (`waiting`, `passkey_required`), every answer carries the request's `expiresAt`, as Touchque has it now
  (a push moved to a passkey during a call gets more time): stop polling once it is past.
- **200** with `$result['approved']`: run the action once. The approval is used up there: the same
  token never approves twice. `Guard::response()` throws for it.
- **401, 403, 408, 423, 429, 500, 503**: `Guard::response($result)` gives the status, the body as it is
  and the headers: `Cache-Control: no-store`, `Retry-After` on 423 and 429, `X-Touchque-State` and
  `X-Touchque-Reason`. For your own error shape, pass your callable:
  `Guard::response($result, fn (array $r) => ['message' => $r['message'], 'code' => $r['code']])`. The
  rules are the middleware's `errorBody` (400 and above only; a JSON object gets `touchque`; your
  callable gets a copy of the step), except that `json_encode()` judges what it returns as it is: Laravel's
  `Arrayable` / `Jsonable` are not converted. A callable that throws, or a result that cannot be encoded,
  is logged and the default body sent; give `Guard::response()` your client as a third argument for its
  logger (default: Laravel's logger in a Laravel app). Encode `null` yourself (Laravel's
  `JsonResponse(null)` sends `{}`).
- **First-time QR**: a user with no phone linked gets the step `enroll` with `enroll.qrCodeDataUrl`, the
  recovery codes and `enroll.expiresAt`. While the first-time QR is up, polls answer
  `{state: "enroll", expiresAt}` without `enroll`: keep showing the QR you have. About 15 s before it
  expires a poll brings a new QR with `enroll.qrCodeDataUrl` and new recovery codes: the old QR and the
  old codes stop working. Pages on `@touchque/web` need 2.1.0.
- **No linking QR** (`Guard::run()`'s 12th argument `$enroll` set to `false`, as the relay's pre-auth
  `POST /login` and passkey registration do): a user with no phone gets 202
  `{"touchque": {"state": "enroll", "reason": "enrollment_off"}}`. It is final: stop polling and tell
  them to link the Touchque app first.
- **Other 202 states** (`passkey_required`, `offline`, an `enroll` with a `reason`) need `@touchque/web`,
  or your own UI following the contract.
- **Rate limits**: `Guard::isStatusPoll()` tells a poll from a new attempt (a poll only reads the status).
  If you count attempts per user, pass `Guard::run()` a last argument `$beforeStart`: a callable it calls
  when a first-time QR poll starts after all (the user linked, or the QR is gone or within about 15 s of
  expiring), to charge that start;
  return a result to answer instead, or null to go on (anything else throws). The relay does this for
  `POST /login`.

## Relay routes for `@touchque/web`

`RelayHandler` serves every route a frontend needs (`POST /login`, enrollment,
passkey ceremonies, offline codes) so you don't hand-write them — the same
routes and rules as the Node SDK's `touchqueRouter`. `POST
/passkey/authenticate/options` with no `email` answers options for any passkey
of your site, for `@touchque/web`'s passkey autofill. In Laravel, bind the
controller once and register the routes:

```php
// a service provider
use Illuminate\Http\Request;
use Touchque\Laravel\TouchqueRelay;
use Touchque\Relay\RelayResponse;

$this->app->singleton(TouchqueRelay::class, fn ($app) => new TouchqueRelay($app->make(\Touchque\Touchque::class), [
    // The user who already passed your password step. Binds POST /login and the
    // offline routes to them; the offline routes stay off (403) without it.
    'getLoginUser' => fn (Request $r) => $r->session()->get('password_verified_user'),
    'onAuthenticated' => function (Request $r, RelayResponse $res, array $info) {
        $r->session()->regenerate();
        $r->session()->put('user', $info['externalUsername']); // the user Touchque approved
    },
    // 'rateLimit' => ['store' => new MyRedisRateLimitStore($redis)],  // see below
]));

// routes/web.php
TouchqueRelay::routes(app('router'), 'touchque');
```

The signed-in user for enrollment and passkey management defaults to
`$request->user()` (override with `'getUserId' => fn (Request $r) => ...`).
Without `getLoginUser`, `POST /login` never shows the linking QR: a user with no
phone gets 202 `{"touchque": {"state": "enroll", "reason": "enrollment_off"}}`.
Pre-auth routes are rate limited per IP and per username (20 / 5 per minute per
route; `429 RATE_LIMITED` + `Retry-After`). Polls of an approval on its way have
their own per-IP budget; a first-time QR poll that starts after all (the user
linked, or the QR is gone or within about 15 s of expiring) counts against the
username's budget like a new attempt. Guard answers of 400 and above carry `X-Touchque-State` (and
`X-Touchque-Reason`). The default counter store is in
memory, which under PHP-FPM starts empty on every request: give it a shared
store by implementing `Touchque\Relay\RateLimitStore` over APCu or Redis, or
pass `'rateLimit' => false` and rate limit in front of the routes.

Without Laravel, build a `RelayHandler` with the same options plus a required
`getUserId`, and call
`$relay->handle($method, $pathAfterYourPrefix, $jsonBody, $clientIp, $userAgent, $headerGetter, $request)`;
it returns a `RelayResponse` (`getStatus()`, `getBody()`, `getHeaders()`,
`send()`), or `null` when no relay route matches.

## Where the first-time QR was asked for

Before it links, the phone shows where the first-time QR was asked for (the city, the browser and the device),
so a user tricked into scanning someone else's QR sees that person's place and device. Touchque records it from
the request for the QR, never in the QR itself: `generateSecret()` for the first QR, and `resetSecret()` for
each new one, which records its own request's place and device.

- **`TouchqueMiddleware` and the relay send the browser's IP and User-Agent for you**, the same ones as with
  the push: the middleware and `TouchqueRelay` take Laravel's `$request->ip()` (it follows your TrustProxies)
  and `$request->userAgent()`, and `RelayHandler` the `$ip` and `$userAgent` you give `handle()`. The
  relay sends them for `POST /login` and `POST /enroll/start`, its reset of a QR not scanned yet included.
- **`Guard::run()` and `$tq->start()` send the `$ip` and `$userAgent` you pass them**, with the push and with
  the request for each QR. Pass none and none is sent.
- **Calling `generateSecret()` or `resetSecret()` yourself**, pass them from the request as you do for
  `$tq->login->request()`. A reset without them leaves the new QR with none: `setupContext` is null.

Touchque never refuses the request over them: it drops a port, ignores a loopback address or one that is not
an IP, strips control characters from the User-Agent and keeps 512 characters of it; when neither is left, as
for an older QR, `setupContext` is null. A User-Agent that is not valid UTF-8 is sent with U+FFFD (the
replacement character) in place of its invalid bytes.

`validateSecret()` returns what was recorded as `setupContext`. It is the phone's call (public on the API),
made after scanning: its `farFromPhone` compares where the QR was asked for with the IP address of whoever
calls it. Called from your server, it compares with your server, not with the phone.

```php
$qr = $tq->auth->generateSecret($user, $request->ip(), $request->userAgent()); // show $qr['qrCodeDataUrl']

$v = $tq->auth->validateSecret($secret); // the phone's call: farFromPhone is measured from the caller
// $v['setupContext']: null, or ['ip' => '203.0.113.7', 'location' => ['city' => 'Berlin', 'country' => 'Germany',
//   'countryCode' => 'DE'], 'device' => ['browser' => 'Safari', 'os' => 'iOS', 'model' => 'iPhone'],
//   'requestedAt' => '2026-11-16T09:30:00.000Z', 'farFromPhone' => true]; a field Touchque does not know is null
```

## The three primitives, if you're not using Laravel

```php
use Touchque\Touchque;

$tq = new Touchque(); // from TQ_API_KEY / TQ_API_SECRET

$step = $tq->start('SEND_MONEY', 'jane@acme.com', ['Amount' => '250 EUR', 'To' => 'DE89...']);
// $step['state']: 'waiting' (show $step['number']) | 'enroll' (show $step['enroll']['qrCodeDataUrl'])
//                 | 'approved' | 'rejected' | 'expired' | 'passkey_required' | 'frozen' | 'blocked'

$latest = $tq->check($step['requestId']);

// Once approved, consume it exactly once, right before doing the protected thing:
$approval = $tq->complete($step['requestId'], 'jane@acme.com', 'SEND_MONEY', ['Amount' => '250 EUR', 'To' => 'DE89...']);
```

`complete()` verifies the approval was actually issued for this user, action
and transaction, and can only be consumed once.

## Passkeys (phishing-resistant)

Push approval and offline codes stop password reuse and push fatigue, but a
real-time phishing proxy can still relay them. A passkey can't be phished —
the browser signs your site's real origin, and Touchque refuses any other
(NIST SP 800-63B-4 §3.2.5). Register one via `$tq->webauthn` on the server and
`@touchque/web`'s `passkeys.register()` in the browser; optionally require it
for critical actions in the Dashboard's Security Policy.

## Offline sign

```php
$ch = $tq->offline->challenge('jane@acme.com', 'WITHDRAW', ['Amount' => '1,250.00 USD', 'Recipient' => 'Jane Doe']);
// show $ch['qrDataUrl'] — the phone scans it offline and shows a 7-character code
$result = $tq->offline->verify($ch['challengeId'], $code);
```

**A QR that follows a push.** Pass the push's request id when the offline QR is the fallback for a push the
user already started (the guard does this for you):

```php
$ch = $tq->offline->challenge('jane@acme.com', 'LOGIN', null, null, null, null, true, $step['requestId']);
// $ch['challengeCode'] is the number to print under the QR when number matching applies.
```

If the user **rejects the push on the phone, the offline QR dies with it**: no new QR is issued for that
sign-in (409 `request_rejected`), a code for a QR already on screen is refused (`reason` = `request_rejected`)
and so is the time-based code (`verifyTotp(..., $requestId)`). With number matching, print `challengeCode` under
the QR: the phone shows it among two decoys and the user taps the match; a wrong tap yields a code that fails
verification.

**A QR for a terminal or a small screen.** `$qrFormat = 'compact'` returns a smaller QR (`qr` starts with `TQ3:`)
for the same challenge and the same 7-character code, and `$includeQrTerminal = true` adds `qrTerminal`: the QR
drawn with Unicode half blocks, ready to print. The answer's `qrFormat` says which format `qr` is. The compact
QR carries no location block, so put what the phone should show in `$details`:

```php
// PHP 8 named arguments (on PHP 7.4, pass the arguments before them in order).
$ch = $tq->offline->challenge('jane@acme.com', 'LOGIN', ['Server' => 'db-1.acme.internal', 'Account' => 'deploy'],
    includeQrImage: false, qrFormat: 'compact', includeQrTerminal: true);
echo $ch['qrTerminal'], "\n"; // then verify() the code the user types, as above
```

## Offline sign-in packs (a device with no network)

For your own device that must sign a person in for days without reaching Touchque (a laptop, a kiosk, a
field tablet): your server asks for "the next N offline sign-ins" of that person on that device, and the
device keeps them. Per slot it gets only a salt, a slow digest (PBKDF2-SHA256) and a QR sealed for the
person's phone: nothing on the device can produce a code. Requires the workspace policies
`offlineSignEnabled` and `offlineDevicePacksEnabled`.

```php
use Touchque\Resources\Offline;

// Your server, right after a sign-in the person approved on the phone at that device itself:
$pack = $tq->offline->issueDevicePack(
    'jane@acme.com',
    ['id' => 'pc-0f1e2d3c4b5a6978', 'name' => 'LAPTOP-JANE'], // one id per device install
    'ACME\\jane',                                            // shown on the phone
    10, 14                                                    // count and validDays: the defaults
);
// Send the pack to the device. Offline, it shows the lowest unused slot's QR ($slot['qr'], or
// $slot['qrTerminal'] in a terminal); the person scans it with the Touchque app, approves and types
// the 10-character code (XXXXX-XXXXX):
if (Offline::verifyDeviceCode($pack['kdf'], $slot, $typed)) {
    // signed in: drop this slot and every lower one, keep ['index' => ..., 'at' => ...] to report
}

// Back online:
$tq->offline->reportDevicePackUse($pack['scope']['id'], 'jane@acme.com', $used);
// A lost, stolen or reinstalled device:
$tq->offline->revokeDeviceScope($pack['scope']['id'], null, 'lost');
```

- Issue a pack only after a sign-in the person approved on the phone **at that device itself**, never for a
  remote session.
- Show the QR of the **lowest unused slot** and accept a code only for that slot; then drop it and every
  lower one.
- Lock after **5 wrong codes in 15 minutes**, refuse when the device's **clock went back** (keep the latest
  time you have seen), and drop a pack's slots at its own `validUntil` (their QRs carry it: a newer pack does not
  extend older slots).
- Report the slots used when the device is back online, and **revoke a lost device**; a reinstalled device
  gets a new scope id. `Offline::normalizeDeviceCode()` and `Offline::formatDeviceCode()` ignore case, spaces
  and dashes.

## Webhooks

```php
use Touchque\Resources\Webhook;

try {
    $event = $tq->webhook->verify($request->getContent(), $request->header('X-Signature'));
} catch (\Touchque\Exceptions\TouchqueWebhookSignatureException $e) {
    return response('', 403); // not from Touchque
}
if (($event['event'] ?? null) === Webhook::EVENT_APPROVAL_REVOKED) {
    endSessionsBuiltOn($event['requestId']);
}
```

Login results carry `status` (`SUCCESS` | `REJECTED`) and, when rejected, a `reason` (`Touchque\Resources\Webhook::REASON_*`):
`user_rejected`, `user_reported_fraud`, `user_reported_coached` (the user said someone on the phone told
them to approve), `risk_reversed`, `risk_step_up`, `approval_signature_invalid`, `device_integrity_failed`,
`vishing_suspected` and `phishing_origin` (see Vishing Shield). Treat a reason you do not know as a rejection.
Event webhooks carry `event` (`Touchque\Resources\Webhook::EVENT_*`): `DEVICE_LINKED`, `DEVICE_UNLINKED`, `PASSKEY_REGISTERED`,
`PASSKEY_DELETED`, `APPROVAL_RECONFIRMED`, `APPROVAL_REVOKED`, `MOBILE_PUSH` (Mobile SDK), `RECOVERY_*` (Never Locked Out:
`STARTED`, `DEVICE_BOUND`, `COOLING`, `COMPLETED`, `VETOED`, `EXPIRED`, `FAILED`) and `ASSIST_*` (help desk: `OPENED`, `ENDED`,
`CHECK_PASSED`, `CHECK_FAILED`, `UNFROZEN`, `CLAIM_CONFIRMED`, `CLAIM_UNVERIFIED`). Ignore events you do not know.

## Shared Signals (security events from Touchque SSO)

After sign-in, Touchque SSO tells your app when something happens to an organization member's account: sessions
revoked, a credential changed or compromised, the account disabled, a device out of compliance. It sends Security
Event Tokens (OpenID Shared Signals Framework 1.0, CAEP and RISC) to the receivers the organization's admin adds
(Organization > Continuous access). `SecurityEventVerifier` checks each one: the RS256 signature with the issuer's
keys (found from its `/.well-known/ssf-configuration`, https only), `typ`, issuer, audience and exactly one event.

Push delivery (RFC 8935): the SET is the request body (`application/secevent+jwt`).

```php
use Touchque\SecurityEventVerifier;
use Touchque\Exceptions\TouchqueSecurityEventException;

$verifier = new SecurityEventVerifier(['issuer' => 'https://sso.touchque.com', 'audience' => 'https://app.example.com']);
try {
    $event = $verifier->verify(file_get_contents('php://input'));
} catch (TouchqueSecurityEventException $e) {
    // temporarily_unavailable: the keys could not be read; 503 makes the transmitter try again.
    http_response_code($e->error === 'temporarily_unavailable' ? 503 : 400);
    echo json_encode(['err' => $e->error, 'description' => $e->getMessage()]);
    exit;
}
if (in_array($event['name'], ['session-revoked', 'account-disabled'], true)) {
    endSessionsOf($event['subject']['email'] ?? null);
}
http_response_code(202);
```

Poll delivery (RFC 8936), with the stream's token: the next poll acknowledges what you handled.

```php
$ack = [];
do {
    $page = SecurityEventVerifier::poll($pollUrl, $streamToken, ['ack' => $ack, 'returnImmediately' => true]);
    $ack = [];
    foreach ($page['sets'] as $jti => $set) {
        handle($verifier->verify($set));
        $ack[] = $jti;
    }
} while ($page['moreAvailable'] || $ack);
```

`$event` has `jti`, `issuer`, `audience`, `issuedAt`, `txn` (the case code of Touchque's decision), `subject`
(`['format' => 'email', 'email' => ...]` for a person), `type`, `name` (`session-revoked`, `credential-change`,
`device-compliance-change`, `account-disabled`, `credential-compromise`; `SecurityEventVerifier::TYPES`) and
`claims`. A SET does not expire: keep the jtis you handled and skip a repeat. A SET you could not handle goes back
in `setErrs` (`[$jti => ['err' => ..., 'description' => ...]]`) instead of `ack`.

## Vishing Shield (someone on the phone guiding the user)

The phone tells Touchque, signed with its hardware key, whether a call was active (or just ended), the screen
was shared or the phone remote-controlled when the user tapped Approve. Depending on the server's mode:

- **Passkey instead.** A user with a passkey finishes in the browser: the request stays open and turns into
  `passkey_required` mid-flight. The step-up flow and the relay handle it; the blocking `$tq->login->verify()` throws
  `TouchquePasskeyRequiredError` (`$e->reason === 'step_up'`). No offline or recovery code can finish such a request.
- **Refused.** A critical action without a passkey is rejected (`reason: vishing_suspected`).
- **Provisional.** Anything else is approved with `provisional` set on the approval array from `Steps::complete`. Let the user
  in, but treat the session as limited: Touchque refuses the user's critical actions (`blocked` / `provisional`)
  until the phone re-confirms after the call (`APPROVAL_RECONFIRMED`). `APPROVAL_REVOKED` (`reason` `COACHED` or
  `UNDO`) means end the session; an approval revoked before you consumed it can no longer be consumed
  (409 `revoked`).

**Mirror Alarm.** The first waiting step carries `canary.url`. `@touchque/web` loads it on the page showing the
sign-in and sends a beacon to it, so a real-time phishing proxy in front of your site shows up as itself: the
approval is refused (`reason: phishing_origin`) and the phone warns the user. Allow the canary host in your
Content-Security-Policy (`img-src` and `connect-src`).

## Touchque Actions (your code in the approval pipeline)

Alerts, step-ups and refusals by country, local time, role or amount, passkeys
for admins — from a template or a few lines of JavaScript, replayed against your
real recent sign-ins before they go live. Full guide: [support.touchque.com/actions](https://support.touchque.com/actions).

```php
$tq->actions->deploy('night-alert', ['trigger' => 'approval.decided',
    'template' => ['id' => 'alert', 'params' => ['channel' => 'slack', 'when' => ['countries' => ['TR'], 'hours' => ['from' => 0, 'to' => 6]]]]]);

$draft = 'exports.onExecute = async (event, api) => { if (event.context?.amount > 10000) api.stepUp("Over 10,000"); };';
$report = $tq->actions->dryRun(['trigger' => 'login.request', 'code' => $draft]); // $report['transitions']
$tq->actions->deploy('big-transfers', ['trigger' => 'login.request', 'code' => $draft]);
```

Give Actions what only your server knows with the middleware's `context` option
(`['context' => fn ($request) => ['roles' => $request->user()->roles]]`), never
shown on the phone. Loosening calls need a capability an admin approves on their
phone. Action types moved to `$tq->actionTypes` in 4.0.

## AI agents (an identity per agent, never your API key)

Register each agent with its **public** key; the private key stays where the agent runs. The agent signs in
with its own key and gets a 10-minute token bound to that key (DPoP).

```php
use Touchque\AgentKeys;
use Touchque\TouchqueAgent;

$keys = AgentKeys::generate();                        // or where the agent runs
$agent = $tq->agents->create('Invoice bot', ['PAY_INVOICE'], [
    'publicKey' => $keys['publicJwk'],
    'ownerEmail' => 'ada@acme.com',                   // accountable; the agent stops if they leave
]);
// store $agent['id'] and $keys['privateJwk'] in the agent's secrets (TQ_AGENT_ID, TQ_AGENT_KEY)

$me = (new TouchqueAgent())->me();                    // in the agent
```

`$tq->agents->suspend($id)` stops one agent at once, `$tq->agents->setKillSwitch(true)` every agent.

```php
$ask = $agent->requestApproval('jane@example.com', 'PAY_INVOICE', [[
    'type' => 'payment_initiation', 'instructedAmount' => ['currency' => 'TRY', 'amount' => '500.00'],
    'creditorName' => 'Jane Doe', 'creditorAccount' => ['iban' => 'TR330006100519786457841326'],
]], ['reason' => 'October rent']);
$token = $agent->waitForApproval($ask['approvalId'])['approvalToken'];

// in your executor, right before paying: used once, only for what you are about to do
$approval = $tq->agents->redeemApproval($token, ['user' => 'jane@example.com', 'type' => 'PAY_INVOICE',
    'authorizationDetails' => ['type' => 'payment_initiation', 'instructedAmount' => ['currency' => 'TRY', 'amount' => '500.00']]]);
```


### Cross App Access (ID-JAG) and A2A agent cards

An organization's identity provider (Touchque SSO) can let one of its apps reach another service for a member with no consent screen (Cross App Access, ID-JAG, an open IETF draft): the app trades the member's ID token for an ID-JAG, then the ID-JAG for an access token at the other service. If you run an authorization server, the verifier checks an ID-JAG (issuer, single audience, your client, expiry, `typ`) and uses it once. Before your agent trusts another agent's A2A card, check its signatures (A2A 1.0 §8.4: JWS over the RFC 8785 canonical card); keys named by `jku` are only fetched from the card's own host or hosts you trust.

```php
use Touchque\AgentCard;
use Touchque\CrossAppAccess;
use Touchque\IdJagVerifier;

$jag = CrossAppAccess::requestIdJag(['issuer' => 'https://sso.touchque.com', 'clientId' => $clientId, 'clientSecret' => $secret,
    'idToken' => $idToken, 'audience' => 'https://auth.files.example']);
$tokens = CrossAppAccess::redeemIdJag(['tokenEndpoint' => 'https://auth.files.example/token', 'clientId' => 'acme',
    'clientSecret' => $filesSecret, 'assertion' => $jag['assertion']]);

// Your own authorization server (jwt-bearer grant). Build the verifier once and keep it: its key cache and
// used-once jtis live in the instance. Under PHP-FPM each request starts empty, so keep the jtis in a shared store:
$verifier = new IdJagVerifier(['issuer' => 'https://sso.touchque.com', 'audience' => 'https://auth.files.example',
    'firstUse' => fn (string $jti, int $exp) => $redis->set("idjag:{$jti}", 1, ['nx', 'ex' => max(1, $exp + 60 - time())])]);
$claims = $verifier->verify($_POST['assertion'], $authenticatedClientId);

AgentCard::verify($cardJson, ['cardUrl' => 'https://agent.example/.well-known/agent-card.json']);
```

Both calls throw `TouchqueIdJagException` when they get no usable answer: for any status but 2xx (a redirect is not followed), with that `$e->status` and the answer's OAuth `error` as `$e->error` (`server_error` when it has none, or one that is not an RFC 6749 error code); `invalid_response` for a 2xx that is not a JSON object (from `requestIdJag`, also one without an ID-JAG); `temporarily_unavailable`, with no status, when the token endpoint cannot be reached or its answer read (refused, DNS, timeout, an answer curl cannot read), curl's error being `$e->getPrevious()`.

**DPoP binding (RFC 9449, optional).** Give one key to both calls: the identity provider binds the ID-JAG to it (`cnf.jkt`), so a copy without the key is useless. `dpopBound` is false when the returned ID-JAG does not carry the key's thumbprint (the identity provider ignored the proof). A token endpoint that answers 400 or 401 `use_dpop_nonce` with a `DPoP-Nonce` header gets the same request once more, with a new proof carrying that nonce, never a third time, when the header is one value of nonce syntax (printable ASCII but space, `"` and `\`); otherwise, or when it still refuses, you get the `TouchqueIdJagException`, with the latest valid nonce the server sent in `$e->dpopNonce` (null when there was none). When `$tokens['token_type']` is `DPoP`, the access token is bound to the key too: each call with it sends `Authorization: DPoP <token>` and a new proof for its method and URL, made with the token. `'method'` is trimmed of ASCII whitespace and uppercased (empty: `POST`), an unknown option such as `'access_token'` or a URL that is not an absolute `http` or `https` URL throws `TouchqueConfigException`, and the proof's `htu` is the URL with scheme and host lowercased, the default port dropped, `/` for an empty path, the path as given, and no query or fragment (the SDK's own proofs for a token endpoint carry its path as curl sends it: dot segments kept, bytes from 0x80 up percent-encoded, percent-encodings in uppercase). The verifier takes the DPoP proof key's thumbprint as its third argument and returns the bound one as `cnfJkt` (null when the ID-JAG is unbound).

```php
use Touchque\AgentKeys;

$dpopKey = CrossAppAccess::createIdJagDpopKey();   // ['privateKey', 'publicJwk', 'thumbprint']; keep it in this process
$jag = CrossAppAccess::requestIdJag(['issuer' => 'https://sso.touchque.com', 'clientId' => $clientId, 'clientSecret' => $secret,
    'idToken' => $idToken, 'audience' => 'https://auth.files.example', 'dpopKey' => $dpopKey]);   // $jag['dpopBound']
$tokens = CrossAppAccess::redeemIdJag(['tokenEndpoint' => 'https://auth.files.example/token', 'clientId' => 'acme',
    'clientSecret' => $filesSecret, 'assertion' => $jag['assertion'], 'dpopKey' => $dpopKey]);

// A call with the DPoP-bound access token: a new proof each time ('nonce' => its DPoP-Nonce when the API asks for one).
$url = 'https://files.example/v1/files';
$headers = [
    'Authorization: DPoP ' . $tokens['access_token'],
    'DPoP: ' . CrossAppAccess::idJagDpopProof($dpopKey, $url, ['method' => 'GET', 'accessToken' => $tokens['access_token']]),
];

// Your own authorization server, once it has verified the request's DPoP proof ($proofJwk: its header's jwk, P-256 or Ed25519):
$claims = $verifier->verify($_POST['assertion'], $authenticatedClientId, AgentKeys::thumbprint($proofJwk));   // $claims['cnfJkt']
```

An authorization server of another company that accepts Touchque ID-JAGs must verify the DPoP proof itself (`typ` `dpop+jwt`, the signature with the public `jwk` in its header, `htm`, `htu`, `iat`, each `jti` once) and any nonce it requires (RFC 9449 section 8) before it calls the verifier: the verifier uses up the ID-JAG's `jti`, so an ID-JAG whose request is refused for its proof afterwards could not be presented again. It must also refuse a bound ID-JAG (`cnf.jkt`) unless the proof key's thumbprint matches; this SDK's `IdJagVerifier::verify()` does the `cnf.jkt` part when given that thumbprint (without it, or with another, a bound ID-JAG is refused before its `jti` is used up).

## Silent sign-ins (stop asking when nothing is new)

A user who approved on their phone in this browser a little while ago, from the same phone, network and country,
with no risk signal since, does not need another push. Touchque's risk engine decides; your server only skips the
push when it says so.

1. In the browser, `@touchque/web` 2.0.0 with `createTouchqueWeb({ browserKey: true })` keeps a non-extractable
   key for your site and sends a fresh, signed proof of it in the `X-Touchque-Browser` header.
2. On the server, turn on `silentSignIn`:

```php
// a service provider
use Illuminate\Http\Request;
use Touchque\Laravel\TouchqueMiddleware;
use Touchque\Laravel\TouchqueRelay;
use Touchque\Relay\RelayResponse;

// The relay's POST /login
$this->app->singleton(TouchqueRelay::class, fn ($app) => new TouchqueRelay($app->make(\Touchque\Touchque::class), [
    'getLoginUser' => fn (Request $r) => $r->session()->get('password_verified_user'),
    'onAuthenticated' => function (Request $r, RelayResponse $res, array $info) {
        // $info['via'] is 'silent' when no push was needed
        $r->session()->regenerate();
        $r->session()->put('user', $info['externalUsername']);
    },
    'silentSignIn' => true, // or ['maxAgeSeconds' => 8 * 3600] for your own limit
]));

// The middleware: when binding it, or in your subclass (protected $silentSignIn = true;)
$this->app->bind(TouchqueMiddleware::class, fn () => new TouchqueMiddleware(
    null, // the client: from the container on the first request
    ['silentSignIn' => true]
));
```

With it on, a new attempt that carries the header first calls `$tq->risk->check()`. Only an answer of exactly
`prompt: false` approves it at once, with nothing sent to the phone: the approval (`$request->attributes->get('touchque')`)
has `assurance` `['method' => 'silent', 'phishingResistant' => false]`, `confirmedVia` `SILENT`, `requestId` `silent`
and `reasons` (`known_browser`, `recent_approval`, `same_phone`, `familiar_network`, `no_risk_signal`); the relay
calls `onAuthenticated` with `'via' => 'silent'`. Anything else, and any error in the check, starts the usual push
with the proof attached, so its approval makes the browser known. Polling with the token never checks again.
`Guard::run()` takes the same option (its 13th and 14th arguments: `$browserProof`, `$silentSignIn`).

Touchque only lets a sign-in through silently when all of this holds: the browser proved its key and was approved
on the phone (a confirmed push, not one approved during a call, or a passkey) within your `maxAgeSeconds` and at most
7 days ago, by the phone that is linked now; the country and the network were seen in the user's earlier approved
sign-ins; the risk engine allows it with no risk signal; and the action is an everyday one. A critical action always
asks. In `shadow` mode (`silentMode`) it always asks and the reasons say what would have happened.

Without the adapters (options are arrays with camelCase keys):

```php
$browserProof = $request->header('X-Touchque-Browser');
$risk = $tq->risk->check([
    'externalUsername' => $user, 'type' => 'LOGIN', 'clientIp' => $request->ip(), 'browserProof' => $browserProof,
]);
if ($risk['prompt'] === false) {
    return openSession($user); // $risk['reasons'] say why
}
$step = $tq->start('LOGIN', $user, null, null, $request->ip(), $request->userAgent(), $browserProof); // the approval makes the browser known

$browsers = $tq->risk->browsers(['externalUsername' => $user])['browsers'];   // for an "approved browsers" list
$tq->risk->forgetBrowsers(['externalUsername' => $user]);                     // all; add 'thumbprint' for one
```

`$tq->login->request()` takes the proof (`$browserProof`) too. Forget a user's browsers after a
password reset or a "sign out everywhere". `check()` reads the answer fail-closed: `prompt` is `false` only when
Touchque answered the boolean `false`. With `login->request()`, pass the check's `correlationId` as
`$parentCorrelationId` on the push that follows (see below).

## Risk level, Device risk and one sign-in across calls

**`riskLevel` instead of a score.** Approvals and decisions say how risky Touchque's risk engine found them in one
word: `low` (allowed without number matching), `medium` (number matching for a signal that is not a blind spot),
`high` (a hard signal), `critical` (the engine refused it), `unknown` (the only friction is a blind spot, such as no
usable address) or `unavailable` (no verdict). It is in the answers of `login->request()`, `login->status()`,
`webauthn->primaryVerify()`, `offline->challenge()`, `offline->verifyTotp()` and `recovery->start()`, and in the
login-result webhooks. `riskScore`, where an answer still has it, is a capped sum of the risk flags' weights, not a
probability: compare `riskLevel`. Older servers leave it out.

**The page's Device risk identification.** With the Device risk tag on the page, the form carries
`touchque_request_id`, or the request the `X-Touchque-Device` header. Pass it as it came as `$deviceRiskRequestId`
to `login->request()`, `risk->check()`, `offline->challenge()`, `offline->verifyTotp()`, `webauthn->primaryVerify()`
and `recovery->start()`: it is sent whenever it is a string, cut to 64 characters. `''` says the page should have
carried one and did not (`device_identification_missing`, measured only); leave it null on pages without the tag.
The offline QR and code, passkey sign-in and recovery also take `$clientSignals`, `$deviceRisk`, `$securityChanges`
and `$context`, as `login->request()` does, so your workspace's access rules and Actions see the same evidence on
every channel.

**One sign-in across calls.** `risk->check()` answers `correlationId`, and so does `webauthn->primaryVerify()` when it
asks for a step-up. Pass it as `$parentCorrelationId` on the `login->request()` that follows for the same user, within
10 minutes: Touchque's risk engine then reads them as one sign-in (any other value is ignored). Set `$passkeyCapable`
to true when your page can run a passkey ceremony for the request: when the risk check asks for a phishing-resistant
approval and the user has a passkey, the request then waits for the passkey (`requiresPasskey`) instead of a push.
`offline->challenge()` and `offline->verifyTotp()` take it too: with it, such a QR or code is refused with
`passkey_required` so your page asks for the passkey.

```php
$device = $request->input('touchque_request_id') ?? $request->header('X-Touchque-Device');
$passed = $tq->webauthn->primaryVerify($attemptId, $response, $request->ip(), $request->userAgent(), $device);
if (!empty($passed['requiresStepUp'])) {
    // PHP 8 named arguments; on PHP 7.4 pass them by position.
    $push = $tq->login->request($passed['externalUsername'], 'LOGIN', clientIp: $request->ip(), deviceRiskRequestId: $device,
        parentCorrelationId: $passed['correlationId'] ?? null, passkeyCapable: true);
    echo $push['riskLevel'] ?? '', ' ', $push['caseCode'] ?? ''; // medium K7P-2QX
}
```

**The adapters do it for you.** `TouchqueMiddleware` and the relay (`RelayHandler`, so `TouchqueRelay`) forward the
page's identification by themselves: the body's `touchque_request_id` first (the middleware reads the form or JSON
body, never the query string; the relay its JSON body), then the `X-Touchque-Device` header (`@touchque/web` sends it,
`Guard::DEVICE_HEADER`). A new attempt sends it on the push and on the silent check (polls send nothing), and the push
after a silent check is linked to it. The relay says it can run the passkey step (`passkeyCapable`); set
`passkeyCapable` on the middleware when your page runs it (`@touchque/web` with the relay mounted). Passkey sign-in
forwards the identification too; the offline routes need none (Touchque links the push the QR follows). Calling
`Guard::run()` yourself: pass `$deviceRisk` and `$passkeyCapable` (its last parameters); `Guard::deviceRiskInput()`
picks the value the way the adapters do.

```php
// These pages always carry the tag (a missing identification is sent as ''), and run the passkey step.
$this->app->bind(TouchqueMiddleware::class, fn () => new TouchqueMiddleware(null, [
    'deviceRiskRequired' => true,
    'passkeyCapable' => true,
]));

new TouchqueRelay($tq, [
    'getLoginUser' => fn (Request $r) => $r->session()->get('password_verified_user'),
    'deviceRisk' => fn (Request $r) => $r->session()->get('device_request_id'), // your own source; false forwards nothing
]);
```

**When the risk check cannot answer.** Your workspace decides (App user policy, "When the risk check cannot
answer"): ask with number matching (the default), refuse critical actions, or refuse. A refusal throws
`TouchqueRiskUnavailableException` (503 `risk_unavailable`): `isRetryable()` is true, try again after
`getRetryAfter()` seconds, and show `getCaseCode()` if it keeps happening. The silent check never refuses: it asks.

## Never Locked Out (lost, dead or new phone)

A user whose phone is gone moves to a new phone without a help desk. Colleagues they named beforehand vouch on their own
phones, each typing a number the user reads them on a call; then a cooling-off (default 60 minutes) lets the old phone, any
voucher or an admin stop it. The risk engine can refuse it or ask for more vouchers, and for 24 hours afterwards critical
actions are refused. It is an option: offer it next to passkeys and the old phone's transfer, never as the only way. Every
step is a hash-chained receipt (`receipts`); a voucher's step carries the signature of their phone's hardware key.

```php
// Settings page, after an approval on the user's phone:
$tq->recovery->setVouchers($user, ['bo@acme.com', 'cy@acme.com']);

// "I lost my phone", after the password:
$r = $tq->recovery->start(['externalUsername' => $user, 'clientIp' => $ip, 'displayName' => 'Ada', 'fallbackVouchers' => $admins]);
showQr($r['bindUri']);                       // the Touchque app on the new phone scans it
$now = $tq->recovery->status($r['recoveryId']); // each voucher's 'code' to read to them
// $now['status']: AWAITING_DEVICE -> VOUCHING -> COOLING -> COMPLETED (or VETOED / EXPIRED / FAILED)

$tq->recovery->veto($r['recoveryId'], 'admin@acme.com'); // an admin who does not believe it
```

## "Why?": case codes instead of guesswork

Every approval decision names a short case code (`K7P-2QX`: 6 characters, no I, O, 0 or 1). A user who was asked to
match a number, needed a passkey or was refused reads it out to your support team, and the team opens the whole
decision by it in the Touchque dashboard (Logs → Look up a case): what went in, each check's verdict (the access rule
that matched, the risk signals that were acted on and the ones only measured), and the single change that would have
let it through. No screenshots, no log digging. The code opens nothing on its own: only your workspace sees its
decisions.

```php
$step = $client->start('WITHDRAW', $user);
// $step['caseCode'] → 'K7P-2QX'; $step['reasons'] → [['code' => 'critical_action', 'text' => 'The action is marked critical']]
try {
    $client->login->request($user, 'LOGIN');
} catch (TouchqueAPIException $e) {
    if ($e->getCaseCode() !== null) {
        show('Tell your support team: ' . $e->getCaseCode());
    }
}
```

`caseCode` is in the `login->request` and `risk->check` answers, the answers of the offline QR and code, passkey
sign-in and `recovery->start`, and every step (the guard keeps it while it waits);
`TouchqueAPIException::getCaseCode()` carries it on refusals.

## Blocking `verify()` and number matching

`$tq->login->verify()` sends the request and waits for the phone in one call. With number matching (your option, a
workspace policy, a critical action or the risk engine can turn it on) the phone asks the user to pick a number,
and the call returns only after they have. Pass `$onChallenge` (the 11th argument; PHP 8: `onChallenge:`): it runs
once, right after the request is created and before the wait. **Show `challengeCode` to the user now; the phone
asks for it.**

```php
$tq->login->verify($user, 'SEND_MONEY', null, 30000, $ip, $userAgent, false, false, null, null,
    function (array $c) {
        if (isset($c['challengeCode'])) {
            notifyUser("Pick {$c['challengeCode']} on your phone", $c['caseCode'] ?? null);
        }
    });
```

It gets an array with `requestId`, `expiresAt` and, when present, `challengeCode`, `reasons` and `caseCode`. It is
not called when only a passkey can approve (`verify()` throws `TouchquePasskeyRequiredError` first). Anything it
throws is logged with `error_log` and ignored: `verify()` keeps waiting. In a web request, where the page hears
nothing until you answer, use the relay or `$tq->start()`: their first answer already carries the number.

Sent the request yourself with `$tq->login->request()`? `$tq->login->waitForApproval($requestId, $timeoutMs = 30000,
$pollIntervalMs = 400)` is the waiting half of `verify()`: the same answer (`approved`, `status`, `requestId`,
`assurance`, `confirmedVia`, `provisional`), and it throws what `verify()` throws while it waits.

## Verifying the device proof (no need to trust Touchque)

Every approval from a phone with a hardware key carries `approvalProof`: the phone's own
signature over the request id, action, number-match code and the exact details it showed.

```php
use Touchque\ApprovalProof;

$ok = ApprovalProof::verify($event['approvalProof'] ?? null, [
    'requestId' => $requestId, 'type' => 'WITHDRAW', 'details' => $details,
    'challengeCode' => $challengeCode,
    'expectedPublicKey' => $user->touchque_device_key, // stored from their first verified approval
]);
```

Without `expectedPublicKey` it returns `false` unless `allowUnpinnedKey` is `true` (trust on first
use — store `$proof['publicKey']`, then pin it).

## Reporting fraud

Learned later that an approved request was fraud? Report it — it is the strongest signal
Touchque's risk engine learns from, and it stays in your audit log:

```php
$tq->login->reportFraud($requestId, 'chargeback', 'Disputed by card holder');
// reason: 'chargeback' | 'account_takeover' | 'social_engineering' | 'other'
```

## Pairing a browser by QR code

Your page shows a QR code, the person scans it with the Touchque app, and the phone that scanned is the one asked to approve, with number matching. Your page sends the thumbprint of its browser key (`@touchque/web` `browserKey.thumbprint()`); the nonce in the QR never leaves your server (Touchque keeps its hash).

```php
$p = $tq->qrPairings->create($keyThumbprint, ['clientIp' => $request->ip(), 'userAgent' => $request->userAgent()]);
// show $p['uri'] (touchque://pair-browser?...) as a QR code; poll:
$now = $tq->qrPairings->get($p['pairingId']);       // waiting -> scanned -> confirmed
if ($now['state'] === 'confirmed') {
    // the 17th argument (PHP 8: qrPairing: $p['pairingId'])
    $tq->login->request($now['externalUsername'], 'LOGIN', null, null, null, false, false, null, null, null, null, null, null, null, null, null, $p['pairingId']);
}
// or: $tq->qrPairings->refuse($p['pairingId'], 'device_not_approved', 'Ask IT to approve this computer.');
```

`get` says `scanned` / `confirmed` once a phone holding one of your users' accounts read it (with `proximity`: same network, same country), `reported` when the person said someone told them to scan it (their 2FA freezes). `refuse` tells the phone why your own checks said no.

## A code typed back on the phone

When a sign-in needs a code another service sent the person (a text message, WhatsApp, e-mail), ask them to type it on the phone instead. The phone encrypts it to a one-time key you made for this request: Touchque only ever holds the ciphertext. Such a request lives 5 minutes.

```php
$key = \Touchque\CodeReply::newKey();   // keep $key['privateKey'] for this request
// the 20th argument (PHP 8: reply: [...])
$sent = $tq->login->request($user, 'LOGIN', null, null, null, false, false, null, null, null, null, null, null, null, null, null, null, null, null,
    ['kind' => 'code', 'key' => $key['publicKey'], 'channel' => 'sms', 'target' => '+**********26']);
$status = $tq->login->status($sent['requestId']);   // once CONFIRMED
$code = isset($status['reply']) ? \Touchque\CodeReply::open($key['privateKey'], $sent['requestId'], $status['reply']['ct']) : null;
```

## Safe Guard (Safe transactions approved on the phone)

TouchqueSafeGuard is a transaction guard for a Safe: a transaction runs only with approvals signed by the P-256 keys on its approvers' phones. You send the raw transaction; the phone decodes it itself, shows its own rows and signs what it computed with a key only its biometrics unlock. Delegatecalls, changes to the Safe and proxy upgrades are governance: scheduled, time-locked and vetoable. A phone without that key yet gets `409 crypto_key_missing`.

```php
use Touchque\SafeApproval;

$target = ['chainId' => 1, 'safe' => $safe, 'guard' => $guard, 'tx' => ['to' => $to, 'value' => '0', 'data' => $data, 'operation' => 0, 'nonce' => 42]];
$sent = $tq->safeGuard->request('treasurer@acme.com', 'safe_payment', $target + [   // an action type from your dashboard
    'config' => ['threshold' => 2, 'govThreshold' => 3, 'govDelay' => 172800, 'exitDelay' => 259200],
    'batchTargets' => [$multiSendCallOnly],
    'approverIndex' => 0,   // this approver's index in the guard
]);
$done = $tq->safeGuard->waitForApproval($sent['requestId']);   // 5 minutes at most
$approval = $done['safeTx']['approval'];

// Check it yourself: your own transaction, the approver's key from the guard on chain, and what
// you are about to do with it: 'approve' (the default) runs it with execTransaction, 'schedule'
// sends a governance change (a delegatecall, a change to the Safe, a proxy upgrade) to the guard.
$purpose = $isGovernanceChange ? 'schedule' : 'approve';   // from your own decoding of $target
$check = SafeApproval::verify($target, $approval, $approverKey, ['approverIndex' => 0, 'purpose' => $purpose]);
if (!$check['valid']) {
    throw new RuntimeException("approval refused: {$check['reason']}");
}
if ($purpose === 'approve') {
    $signatures = SafeApproval::withApprovals($ownerSignatures, [$approval]);   // execTransaction(..., $signatures)
} else {
    $data = SafeApproval::scheduleCall($safe, $check['governanceHash'], [$approval]);   // a call to the guard; runs after govDelay
}
```

`SafeApproval::verify` makes the guard's check off chain, so a co-signer or your own server never has to trust Touchque: it computes the Safe transaction hash (EIP-712) and the governance hash from the raw fields, rebuilds the 149-byte message the phone signed and checks the P-256 signature (ext-openssl). Without `purpose` only an ordinary approval (`approve`) passes: an approval to schedule a change covers no nonce or gas fields and is never one to execute, so name `'purpose' => 'schedule'` when that is what you send. It refuses a high `s`, an approval that expired or is valid for more than a day, another approver index, and, when you pass `rows` or `displayDigest` from your own decoding, rows the phone did not show. `reason` is `approval_malformed`, `public_key_invalid`, `approver_index_mismatch`, `approval_expired`, `rows_differ`, `high_s` or `signature_invalid`. `SafeApproval::safeTxHash`, `governanceHash`, `message` and `displayDigest` are public too.

## Errors

All SDK exceptions extend `TouchqueException`: `TouchqueAPIException`,
`TouchqueNetworkException`, `TouchqueConfigException`,
`TouchquePasskeyRequiredError`.

Refusals to branch on are in `TouchqueErrorCodes` (`$e->getErrorCode()`; `$e->getReason()` says by what):
`risk_unavailable` (503: the risk check could not answer and your workspace refuses then; a
`TouchqueRiskUnavailableException`, still a `TouchqueAPIException`, with `isRetryable()` true and `getRetryAfter()`),
`phone_not_attested` (403: your workspace accepts only an attested phone here), `passkey_required` (403, reason
`'action'`: one of your Touchque Actions, or `'risk'`: the risk check), `blocked` (403, reason `'action'`, `'risk'`,
`'geo_policy'`, `'access_policy'`…) and `requested_by_not_allowed` (400: a platform-only field). `offline->verify()`
and `offline->verifyTotp()` return these as `['approved' => false, 'reason', 'detail'?]` (`detail`: what lay behind
it), except `risk_unavailable`, which they throw.

A feature your organization cannot use here throws a `TouchqueFeatureException` (still a `TouchqueAPIException`, status 403) with `getFeature()` (`device_risk`, `ai_agents`…) and `getFeatureReason()`: `TouchqueFeatureNotInPlanException`, `TouchqueFeatureReadOnlyException` or `TouchqueFeatureOffException` — not in its plan (Touchque turns modules on: ask Touchque support at support.touchque.com), being turned off (reads work for 14 days, changes are refused) or switched off on this Touchque deployment.

### Case codes and request ids

Every `TouchqueAPIException` carries two ids, 5xx errors included:

- `$e->getCaseCode()`: the code to show your end user, e.g. "Something went wrong. Tell support: 7K2-P9Q-XMB". A 5xx
  answer carries an error code (9 characters, XXX-XXX-XXX); a refusal carries its "Why?" code (`K7P-2QX`).
  It may be null.
- `$e->getRequestId()`: the call's `X-Request-Id`. Log it with your own error.

Your team can open the code in the Touchque dashboard (Reports → Errors); an error opened there shows its request id, to match your logs. Every API request sends `X-Request-Id`: pass a
callable as `Config`'s seventh argument, `requestId` (`new Config(null, null, null, 10000, null, false, fn () => $yourIncomingRequestId)`),
to reuse your own id (1-64 of `A-Z a-z 0-9 . _ -`), otherwise the SDK sends `rq_` and 16 random characters. A
`TouchqueNetworkException` carries the `getRequestId()` it sent.

```php
try {
    $tq->login->request($username);
} catch (TouchqueAPIException $e) {
    $logger->error('Touchque call failed', ['requestId' => $e->getRequestId(), 'caseCode' => $e->getCaseCode()]);
    $message = $e->getCaseCode() ? 'Tell support: ' . $e->getCaseCode() : 'Please try again.';
}
```

## Security

- Every API request is signed HMAC-SHA256 (method, path+query, timestamp, nonce, body hash).
- The `X-Touchque-Token` a frontend echoes back is itself signed and bound to
  one user + action + transaction digest.
- An approval is consumed exactly once, server-side.
- Your API secret never leaves your server.

See [SECURITY.md](https://github.com/Touchque/touchque-php/blob/main/SECURITY.md) to report a vulnerability.

## Requirements

- PHP 7.4+ (CI runs PHP 8.2); `ext-curl` and `ext-json`, plus `ext-openssl` for approval proofs and `ext-sodium` for Ed25519 agent keys
- A [Touchque Dashboard](https://dashboard.touchque.com) account
- Laravel 10+ for the bundled middleware (optional)

## Logging

The SDK writes nothing to `error_log()` on its own. To see its own problems (a misconfigured guard, a failed `$onChallenge`, a relay without `getLoginUser`), pass a PSR-3 logger or a `callable(string $level, string $message)` as `Config`'s fifth argument: `new Config(null, null, null, 10000, $logger)` (keys and URL from the environment, 10 s timeout), or `new Config(null, null, null, 10000, null, true)` for `error_log()`. Lines carry an error's class and message, never the request. When the default client cannot be built (a missing key: `TouchqueMiddleware`, `Guard::run(null, …)`), there is no Config to carry your logger: that is logged once through Laravel's logger in a Laravel app, and nowhere outside one. For `Guard::run(null, …)` to log through your logger otherwise, give `Guard::setDefaultClient()` a client built with it (or bind one in Laravel's container).

## License

MIT © [Touchque](https://touchque.com)

## Touchque Login (hosted sign-in)

Sign-up and sign-in pages for your own customers, on your brand, with OpenID Connect. See [support.touchque.com/touchque-login](https://support.touchque.com/touchque-login) for this SDK's client and a quickstart.

### Passkey domain

A passkey works only on the domain it was made for (its relying party ID). By default that is the host it was made
on (`acme.login.touchque.com` or a custom domain), so it does not work on another host. Set a passkey domain before
customers make passkeys, and passkeys made on any of your sign-in hosts under it belong to it:

```php
$tq->identity->setPasskeyDomain('acme.com'); // passkeys made on login.acme.com belong to acme.com
$tq->identity->setPasskeyDomain(null);       // each host its own again ('' does the same)
```

Only a proved domain: one of your verified custom domains, or a domain above one of them that your organization
verified (Organization → Domains in the dashboard). The answer is the tenant, with `passkeyDomain`. A refusal throws
`TouchqueAPIException` with its code in `getData()['error']`:

- 409 `passkeys_exist`: customer passkeys would stop working (`getData()['count']` of them);
- 409 `not_your_domain`: the domain is not proved;
- 409 `organization_unavailable`: your organization's domains could not be read (try again);
- 400 `invalid_request` with `getData()['field']` `passkeyDomain`: not a domain;
- 400 `invalid_request` with `getData()['field']` `slug`: Touchque Login is not set up for the workspace yet (set it
  up first with `updateTenant(['slug' => 'acme', 'displayName' => 'Acme'])`).

Custom domains: `customDomains->create(['domain' => 'login.acme.com'])` answers the DNS records to add. Touchque
checks a new domain every 5 minutes for 72 hours (`autoCheckUntil`), or now with `customDomains->verify($id)`, which
answers the domain; `dns` is what its DNS said (`points`, `cloudflareProxy`, `caaBlocks`, `problems`).
`customDomains->list()` returns the domains, `customDomains->get($id)` one of them (404 `not_found` when there is
none), and `customDomains->overview()` the whole answer: `domains`, your organization's `verifiedDomains` (null when
they could not be read) and `slugPasskeys`, customer passkeys made on `{slug}.login.touchque.com`, which do not work on
a custom domain.

### Moving customers in from your user database

Customers sign in with the passwords they already have, with no bulk import: while the user store is on, Touchque
asks your endpoint about an address that has no account in Touchque Login yet and makes the account from your
answer. A password checked this way is kept by Touchque (Argon2id) and your endpoint is never asked about that
customer again.

```php
$tq->identity->setUserStore(['url' => 'https://api.acme.com/touchque/user-store', 'enabled' => true]);
$tq->identity->testUserStore();         // one signed user_store.ping: ['ok' => true, 'error' => null, 'ms' => 84]
$store = $tq->identity->getUserStore(); // url, enabled, active, movedIn, lastCall, paused
$tq->identity->removeUserStore();       // stop asking; accounts already moved in stay
```

Touchque POSTs JSON to your endpoint, signed like its webhooks: `user_store.verify_password` {email, password} at a
password sign-in, `user_store.get_user` {email} at an email code, "forgot password" or a sign-up (the account is made
without a password; the code or the reset proves the inbox), `user_store.ping` from `testUserStore()`. Each also
carries `tenant`, `timestamp` and `jti`. The password is forwarded as it was posted: `verify()` returns an unpaired
UTF-16 surrogate in it as U+FFFD. Answer within 5 seconds:

```php
use Touchque\Exceptions\TouchqueWebhookSignatureException;

try {
    $call = $tq->webhook->verify(file_get_contents('php://input'), $_SERVER['HTTP_X_SIGNATURE'] ?? null);
} catch (TouchqueWebhookSignatureException $e) {
    http_response_code(403); // not from Touchque
    exit;
}
$row = isset($call['email']) ? $db->customerByEmail($call['email']) : null;
if ($row && $call['event'] === 'user_store.verify_password' && !password_verify($call['password'], $row['hash'])) {
    $row = null; // a wrong password and an unknown address get the same answer
}
header('Content-Type: application/json');
echo json_encode(['user' => $row ? ['id' => $row['id'], 'email' => $row['email'], 'emailVerified' => (bool)$row['verified'], 'name' => $row['name']] : null]);
```

`user` takes `id` (required; kept as the account's `externalId`), `email` (the address asked), `emailVerified`,
`name`, `givenName`, `familyName`, `nickname`, `picture` (https), `locale`, `phone`, `userMetadata` and
`appMetadata`. `{"user": null}` or a 404 is no such customer. Any other answer, a redirect, a timeout or a body that is
not JSON is "unavailable": the sign-in is not refused as a wrong password, and 5 in a row pause your endpoint for a
minute (`paused`). The user store needs passwords on: `setUserStore()` answers 409 `passwords_off` while they are off,
and turning them off answers 409 `user_store_on` while it is on. `setUserStore()` keeps what you leave out; the first
time it needs `url` (https) and turns the store on unless `enabled` is false. `testUserStore()` (null or '') pings the
endpoint set, and `testUserStore($url)` a URL before you save it; a failed ping is an answer (`ok` false), not an
exception.
