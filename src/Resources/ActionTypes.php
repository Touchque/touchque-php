<?php

namespace Touchque\Resources;

use Touchque\Http\HttpClient;

/** Action types ("LOGIN", "SEND_MONEY", …) — what a user is asked to
 * approve. Define them from code at start-up instead of clicking them into
 * the Dashboard. (Before 4.0 this was `$tq->actions`; `$tq->actions` is
 * Touchque Actions now.) */
class ActionTypes
{
    /** The Second Thought questions an action type can ask (at most two). */
    public const SECOND_THOUGHT_QUESTIONS = [
        'someone_guiding',
        'safe_account',
        'remote_access',
        'asked_for_code',
        'support_call',
        'met_online',
        'promised_return',
        'know_recipient',
        'sim_in_hand',
    ];

    /**
     * The categories an action type can have (Touchque matches them in any
     * case and stores them lower-case). The category groups the action type
     * statistics (dashboard → Action types → Statistics); a request still names
     * only its type.
     */
    public const CATEGORIES = [
        'sign_in',
        'payment',
        'transfer',
        'account',
        'security',
        'data_access',
        'admin',
        'other',
    ];

    private HttpClient $http;

    public function __construct(HttpClient $http)
    {
        $this->http = $http;
    }

    /**
     * Creates the action type, or updates its name, description, critical flag,
     * Second Thought questions and category. Safe to call on every start-up: it
     * never re-enables a type an admin disabled.
     *
     * `$secondThought`: ['questions' => [...], 'locale' => 'tr' | 'en'], at most
     * two of SECOND_THOUGHT_QUESTIONS, asked on the phone before Approve. A
     * risky answer never refuses: the approval comes back `provisional` and
     * the phone asks "Was this you?" later. ['questions' => []] turns them
     * off; null keeps what the Dashboard has.
     *
     * `$category`: one of CATEGORIES (any case). Left out, the call keeps what
     * the Dashboard has; null clears it. Any other value is refused with a
     * TouchqueAPIException (400 `invalid_request`, `getData()['field']`
     * `'category'`).
     *
     * @return array{id: string, type: string, name: string, description: string, critical: bool, active: bool, secondThought: ?array, category: ?string}
     *   The action type; `category` is null when it has none (absent from older servers).
     */
    public function define(string $type, ?string $name = null, ?string $description = null, ?bool $critical = null, ?array $secondThought = null, ?string $category = null): array
    {
        $body = ['type' => $type, 'name' => $name ?? $type];
        if ($description !== null) {
            $body['description'] = $description;
        }
        if ($critical !== null) {
            $body['critical'] = $critical;
        }
        if ($secondThought !== null) {
            $body['secondThought'] = $secondThought;
        }
        // Sent only when passed (positionally or by name): null clears it.
        if (func_num_args() >= 6) {
            $body['category'] = $category;
        }
        return $this->http->post('/action-types', $body);
    }

    /**
     * The workspace's action types.
     *
     * @return array<int, array{type: string, name?: string, description?: string, critical: bool, active?: bool, secondThought: ?array, category: ?string}>
     *   Each one's `category` is one of CATEGORIES, or null when it has none
     *   (absent from older servers).
     */
    public function list(): array
    {
        return $this->http->get('/action-types');
    }
}
