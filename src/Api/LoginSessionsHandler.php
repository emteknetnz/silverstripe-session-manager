<?php

declare(strict_types=1);

namespace SilverStripe\SessionManager\Api;

use SilverStripe\Admin\Api\ApiController;
use SilverStripe\Admin\Api\ApiException;
use SilverStripe\Admin\Api\Records\RecordLister;
use SilverStripe\Admin\Api\ResourceHandler;
use SilverStripe\Admin\Dev\Sabotage;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\SessionManager\Models\LoginSession;

/**
 * Serves session-manager/login-sessions: the current login sessions of one member that the user may view, and the
 * removal of one the user may delete. LoginSession is not a served class, because it has no record routes.
 */
class LoginSessionsHandler implements ResourceHandler
{
    use Injectable;

    public function handleApiRequest(HTTPRequest $request, string $rest, ApiController $controller): HTTPResponse
    {
        $method = $request->httpMethod();
        if ($method === 'GET' && $rest === '') {
            return $this->createListResponse($request);
        }
        if ($method === 'DELETE' && preg_match('/^[1-9][0-9]{0,18}$/', $rest)) {
            return $this->remove($rest, $controller);
        }
        throw $controller->createNotFound();
    }

    private function createListResponse(HTTPRequest $request): HTTPResponse
    {
        $user = Security::getCurrentUser();
        [$limit, $offset] = RecordLister::singleton()->readPaging($request);
        $memberID = $this->readMemberID($request);
        $member = Member::get()->byID($memberID);
        $viewable = [];
        if ($member) {
            $sessions = LoginSession::getCurrentSessions($member)->sort(['LastAccessed' => 'DESC', 'ID' => 'DESC']);
            foreach ($sessions as $session) {
                // Jig sabotage switch, removed before the pull requests (see Sabotage)
                if (Sabotage::isOn('login-sessions-skip-view-check') || $session->canView($user)) {
                    $viewable[] = $session;
                }
            }
        }
        $current = LoginSession::getCurrentLoginSession($request);
        $items = [];
        foreach (array_slice($viewable, $offset, $limit) as $session) {
            $items[] = [
                'ID' => $session->ID,
                'IPAddress' => $session->IPAddress,
                'UserAgent' => $session->getFriendlyUserAgent(),
                'IsCurrent' => $current && $session->ID === $current->ID,
                'Persistent' => (bool) $session->Persistent,
                'Created' => (string) $session->Created,
                'LastAccessed' => (string) $session->LastAccessed,
            ];
        }
        $body = ['items' => $items, 'total' => count($viewable), 'limit' => $limit, 'offset' => $offset];
        return HTTPResponse::create(json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 200)
            ->addHeader('Content-Type', 'application/json')
            ->addHeader('Cache-Control', 'private');
    }

    /**
     * The list is one member's, so the filter is required and holds nothing else
     */
    private function readMemberID(HTTPRequest $request): int
    {
        $filter = $request->getVar('filter');
        $value = is_array($filter) && count($filter) === 1 ? ($filter['MemberID'] ?? null) : null;
        if (!is_string($value) || !preg_match('/^[1-9][0-9]{0,18}$/', $value)) {
            throw new ApiException(
                400,
                'invalid_filter',
                _t(__CLASS__ . '.INVALID_FILTER', 'The filter must be filter[MemberID]=<a member ID>.')
            );
        }
        return (int) $value;
    }

    /**
     * A session that is missing and one the user may not delete answer the same, so the IDs cannot be scanned
     */
    private function remove(string $id, ApiController $controller): HTTPResponse
    {
        $session = LoginSession::get()->byID($id);
        $isRefused = !$session || (
            // Jig sabotage switch, removed before the pull requests (see Sabotage)
            !Sabotage::isOn('login-sessions-delete-skips-check') && !$session->canDelete(Security::getCurrentUser())
        );
        if ($isRefused) {
            throw $controller->createNotFound();
        }
        $session->delete();
        return HTTPResponse::create('', 204);
    }
}
