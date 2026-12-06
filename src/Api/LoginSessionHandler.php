<?php

namespace SilverStripe\SessionManager\Api;

use SilverStripe\Admin\Api\ApiController;
use SilverStripe\Admin\Api\ApiException;
use SilverStripe\Admin\Api\RecordResolver;
use SilverStripe\Admin\Api\ResourceHandler;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\ORM\DataObject;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\SessionManager\Models\LoginSession;

/**
 * The two routes of the session list under /admin/api/session-manager/login-sessions. LoginSession is on the
 * deny list, so these are fixed operations that call the model's canView() and canDelete().
 */
class LoginSessionHandler implements ResourceHandler
{
    use Injectable;

    public function handleApiRequest(HTTPRequest $request, string $rest, ApiController $controller): HTTPResponse
    {
        $method = $request->httpMethod();
        if ($method === 'GET' && $rest === '') {
            return $controller->jsonSuccess(200, $this->list($request))->addHeader('Cache-Control', 'private');
        }
        if ($method === 'DELETE' && $rest !== '' && !str_contains($rest, '/')) {
            $this->remove($rest);
            return $controller->jsonSuccess(204);
        }
        throw RecordResolver::singleton()->createNotFound();
    }

    /**
     * Only the sessions of the named member that the user may view, so another member's ID gives an empty list.
     *
     * @return array{items: array, total: int, limit: int, offset: int}
     */
    public function list(HTTPRequest $request): array
    {
        $member = Security::getCurrentUser();
        if (!$member) {
            throw new ApiException(401, 'unauthenticated', 'You must be logged in to use the admin API.');
        }
        $filter = $request->getVar('filter');
        $memberID = is_array($filter) ? ($filter['MemberID'] ?? null) : null;
        if (!is_string($memberID) || !preg_match('/^[1-9][0-9]*$/', $memberID) || count($filter) !== 1) {
            throw new ApiException(400, 'invalid_filter', 'The list needs filter[MemberID] with a member ID.');
        }
        $owner = DataObject::get(Member::class)->byID($memberID);
        $items = [];
        if ($owner) {
            foreach (LoginSession::getCurrentSessions($owner) as $session) {
                if ($session->canView($member)) {
                    $items[] = $this->representSession($session);
                }
            }
        }
        $total = count($items);
        return ['items' => $items, 'total' => $total, 'limit' => $total, 'offset' => 0];
    }

    /**
     * A missing session and one the user may not delete give the same 404, so IDs cannot be scanned.
     */
    public function remove(string $id): void
    {
        $member = Security::getCurrentUser();
        $session = preg_match('/^[1-9][0-9]*$/', $id) ? LoginSession::get()->byID($id) : null;
        if (!$member || !$session || !$session->canDelete($member)) {
            throw new ApiException(404, 'not_found', 'The resource does not exist.');
        }
        $session->delete();
    }

    private function representSession(LoginSession $session): array
    {
        return [
            'ID' => (int) $session->ID,
            'IPAddress' => $session->IPAddress,
            'UserAgent' => $session->getFriendlyUserAgent(),
            'IsCurrent' => $session->isCurrent(),
            'Persistent' => (bool) $session->Persistent,
            'Created' => $session->Created,
            'LastAccessed' => $session->LastAccessed,
        ];
    }
}
