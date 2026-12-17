<?php

namespace SilverStripe\SessionManager\Tests\Api;

use PHPUnit\Framework\Attributes\DataProvider;
use SilverStripe\Admin\Dev\Probe\Probe;
use SilverStripe\Admin\Tests\Api\SecurityApiTestCase;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\SessionManager\Models\LoginSession;
use SilverStripe\SessionManager\Tests\Api\LoginSessionsTest\ViewEverySession;

class LoginSessionsTest extends SecurityApiTestCase
{
    private const LIST = 'admin/api/session-manager/login-sessions';

    protected static $required_extensions = [
        LoginSession::class => [ViewEverySession::class],
    ];

    protected function setUp(): void
    {
        parent::setUp();
        // ago() is read when a session is made and again when it is asserted, so the clock must not move between them
        DBDatetime::set_mock_now(DBDatetime::now()->getValue());
        ViewEverySession::setOn(false);
    }

    protected function tearDown(): void
    {
        ViewEverySession::setOn(false);
        parent::tearDown();
    }

    private function ago(int $seconds): string
    {
        return date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - $seconds);
    }

    private function createSession(
        Member $member,
        string $lastAccessed,
        bool $persistent = false,
        ?string $userAgent = null,
        ?string $ipAddress = '192.0.2.1'
    ): LoginSession {
        $session = LoginSession::create([
            'MemberID' => $member->ID,
            'LastAccessed' => $lastAccessed,
            'Persistent' => $persistent,
            'IPAddress' => $ipAddress,
            'UserAgent' => $userAgent,
        ]);
        $session->write();
        return $session;
    }

    /**
     * @return int[]
     */
    private function expectedIDs(Member $member): array
    {
        $ids = [];
        $sessions = LoginSession::getCurrentSessions($member)->sort(['LastAccessed' => 'DESC', 'ID' => 'DESC']);
        foreach ($sessions as $session) {
            $ids[] = (int) $session->ID;
        }
        return $ids;
    }

    private function listFor(Member $member, string $extra = ''): HTTPResponse
    {
        return $this->send(
            'GET',
            LoginSessionsTest::LIST . '?filter[MemberID]=' . $member->ID . $extra,
            null,
            'login-session-list'
        );
    }

    private function queryCountOf(HTTPResponse $response): int
    {
        $id = $response->getHeader('X-Request-Id');
        foreach (Probe::collected() as $line) {
            if ($line['type'] === 'request' && ($line['rid'] ?? null) === $id) {
                return $line['queryCount'];
            }
        }
        $this->fail("No request line in the probe for request $id");
    }

    private function flattenFields(array $fields): array
    {
        $flat = [];
        foreach ($fields as $field) {
            $flat[] = $field;
            array_push($flat, ...$this->flattenFields($field['children'] ?? []));
        }
        return $flat;
    }

    /**
     * @return array[]
     */
    private function loginSessionFields(Member $member): array
    {
        $response = $this->send(
            'GET',
            SecurityApiTestCase::ROOT . 'members/' . $member->ID . '/schema',
            null,
            'form-schema'
        );
        $this->assertStatus(200, $response);
        $answer = $this->decode($response);
        $this->assertArrayNotHasKey('warnings', $answer['meta'] ?? []);
        return array_values(array_filter(
            $this->flattenFields($answer['schema']['fields']),
            fn (array $field) => $field['name'] === 'LoginSessions'
        ));
    }

    public function testOwnListIsThePagedEnvelopeOfCurrentSessionsNewestFirst(): void
    {
        $actor = $this->logInAsRole('administrator');
        $agent = 'Mozilla/5.0 (X11; Linux x86_64; rv:137.0) Gecko/20100101 Firefox/137.0';
        $a = $this->createSession($actor, $this->ago(600), false, $agent);
        $b = $this->createSession($actor, $this->ago(1200), true);
        $c = $this->createSession($actor, $this->ago(1800));
        $d = $this->createSession($actor, $this->ago(1800));
        $expectedIDs = $this->expectedIDs($actor);
        $response = $this->listFor($actor);
        $this->assertStatus(200, $response);
        $body = $this->decode($response);
        $keys = array_keys($body);
        sort($keys);
        $this->assertSame(['items', 'limit', 'offset', 'total'], $keys);
        $this->assertSame(count($expectedIDs), $body['total']);
        $this->assertSame(20, $body['limit']);
        $this->assertSame(0, $body['offset']);
        $ids = array_column($body['items'], 'ID');
        $this->assertSame($expectedIDs, $ids);
        $this->assertLessThan(array_search($b->ID, $ids), array_search($a->ID, $ids));
        $this->assertLessThan(array_search($d->ID, $ids), array_search($b->ID, $ids));
        $this->assertLessThan(array_search($c->ID, $ids), array_search($d->ID, $ids));
        $byID = array_column($body['items'], null, 'ID');
        foreach ($body['items'] as $item) {
            $itemKeys = array_keys($item);
            sort($itemKeys);
            $this->assertSame(
                ['Created', 'ID', 'IPAddress', 'IsCurrent', 'LastAccessed', 'Persistent', 'UserAgent'],
                $itemKeys
            );
            $this->assertIsInt($item['ID']);
        }
        $itemA = $byID[(int) $a->ID];
        $this->assertSame('192.0.2.1', $itemA['IPAddress']);
        $this->assertNotSame('', $a->getFriendlyUserAgent());
        $this->assertSame($a->getFriendlyUserAgent(), $itemA['UserAgent']);
        $this->assertFalse($itemA['Persistent']);
        $this->assertFalse($itemA['IsCurrent']);
        $this->assertSame($this->ago(600), $itemA['LastAccessed']);
        $this->assertSame(LoginSession::get()->byID($a->ID)->Created, $itemA['Created']);
        $itemB = $byID[(int) $b->ID];
        $this->assertTrue($itemB['Persistent']);
        $this->assertSame('', $itemB['UserAgent']);
        $current = array_values(array_filter($body['items'], fn (array $item) => $item['IsCurrent']));
        $this->assertCount(1, $current);
        $this->assertEquals($this->session()->get('activeLoginSession'), $current[0]['ID']);
    }

    public function testSessionWithNoIPAddressListsItAsNull(): void
    {
        $actor = $this->logInAsRole('administrator');
        $session = $this->createSession($actor, $this->ago(60), false, null, null);
        $response = $this->listFor($actor);
        $this->assertStatus(200, $response);
        $items = array_values(array_filter(
            $this->decode($response)['items'],
            fn (array $item) => $item['ID'] === (int) $session->ID
        ));
        $this->assertCount(1, $items);
        $this->assertNull($items[0]['IPAddress']);
    }

    public function testExpiredSessionIsLeftOutAndOldPersistentOneStays(): void
    {
        $actor = $this->logInAsRole('administrator');
        $expired = $this->createSession($actor, $this->ago(3 * 86400));
        $persistent = $this->createSession($actor, $this->ago(3 * 86400), true);
        $response = $this->listFor($actor);
        $this->assertStatus(200, $response);
        $body = $this->decode($response);
        $ids = array_column($body['items'], 'ID');
        $this->assertContains((int) $persistent->ID, $ids);
        $this->assertNotContains((int) $expired->ID, $ids);
        $this->assertSame(count($body['items']), $body['total']);
    }

    public function testAnotherMembersIDAndAnIDThatIsNoMemberAnswerTheSameEmptyList(): void
    {
        $this->createSession($this->plain, $this->ago(60));
        $this->createSession($this->plain, $this->ago(120));
        $this->logInAsRole('administrator');
        $other = $this->listFor($this->plain);
        $this->assertStatus(200, $other);
        $noMember = $this->send(
            'GET',
            LoginSessionsTest::LIST . '?filter[MemberID]=' . (Member::get()->max('ID') + 1000),
            null,
            'login-session-list'
        );
        $this->assertStatus(200, $noMember);
        $this->assertSame([], $this->decode($other)['items']);
        $this->assertSame(0, $this->decode($other)['total']);
        $this->assertSame($this->decode($other), $this->decode($noMember));
    }

    public function testModelDecidesWhoseSessionsAreListed(): void
    {
        $first = $this->createSession($this->plain, $this->ago(60));
        $second = $this->createSession($this->plain, $this->ago(120));
        ViewEverySession::setOn(true);
        $this->logInAsRole('editor');
        $response = $this->listFor($this->plain);
        $this->assertStatus(200, $response);
        $body = $this->decode($response);
        $this->assertSame(2, $body['total']);
        $this->assertSame([(int) $first->ID, (int) $second->ID], array_column($body['items'], 'ID'));
    }

    public static function provideFilterIsRequired(): array
    {
        return [
            'no query' => ['query' => ''],
            'not a number' => ['query' => '?filter[MemberID]=abc'],
            'zero' => ['query' => '?filter[MemberID]=0'],
            'negative' => ['query' => '?filter[MemberID]=-1'],
            'another filter beside it' => ['query' => '?filter[MemberID]={self}&filter[IPAddress]=192.0.2.1'],
            'another filter alone' => ['query' => '?filter[IPAddress]=192.0.2.1'],
            'filter is not a map' => ['query' => '?filter=1'],
        ];
    }

    #[DataProvider('provideFilterIsRequired')]
    public function testFilterIsRequired(string $query): void
    {
        $this->logInAsRole('administrator');
        $response = $this->send('GET', LoginSessionsTest::LIST . $this->expand($query), null, 'login-session-list');
        $this->assertSingleError(400, 'invalid_filter', $response);
    }

    public function testListPagesWithLimitAndOffsetAndABadLimitIsRefused(): void
    {
        $actor = $this->logInAsRole('administrator');
        $this->createSession($actor, $this->ago(600));
        $this->createSession($actor, $this->ago(1200));
        $expectedIDs = $this->expectedIDs($actor);
        $this->assertCount(3, $expectedIDs);
        $response = $this->listFor($actor, '&limit=1&offset=1');
        $this->assertStatus(200, $response);
        $body = $this->decode($response);
        $this->assertSame(3, $body['total']);
        $this->assertSame(1, $body['limit']);
        $this->assertSame(1, $body['offset']);
        $this->assertCount(1, $body['items']);
        $this->assertSame($expectedIDs[1], $body['items'][0]['ID']);
        $this->assertSingleError(400, 'invalid_paging', $this->listFor($actor, '&limit=0'));
    }

    public function testRequestWithNoLoginIsUnauthenticated(): void
    {
        $session = $this->createSession($this->plain, $this->ago(60));
        $this->actAs('anonymous');
        $this->assertSingleError(401, 'unauthenticated', $this->listFor($this->plain));
        $this->assertSingleError(
            401,
            'unauthenticated',
            $this->send('DELETE', LoginSessionsTest::LIST . '/' . $session->ID, null, 'error')
        );
        $this->assertNotNull(LoginSession::get()->byID($session->ID));
    }

    public function testListRunsTheSameNumberOfQueriesForTwoSessionsAndForTen(): void
    {
        $actor = $this->logInAsRole('administrator');
        $this->createSession($actor, $this->ago(60));
        $this->listFor($actor, '&limit=50');
        $few = $this->listFor($actor, '&limit=50');
        $this->assertStatus(200, $few);
        $this->assertCount(2, $this->decode($few)['items']);
        $fewCount = $this->queryCountOf($few);
        for ($i = 0; $i < 8; $i++) {
            $this->createSession($actor, $this->ago(70 + $i * 10));
        }
        $this->listFor($actor, '&limit=50');
        $many = $this->listFor($actor, '&limit=50');
        $this->assertStatus(200, $many);
        $this->assertCount(10, $this->decode($many)['items']);
        $this->assertGreaterThan(0, $fewCount);
        $this->assertSame($fewCount, $this->queryCountOf($many));
    }

    public function testDeleteOfAnOwnSessionRemovesItAndAnswersNoContent(): void
    {
        $actor = $this->logInAsRole('editor');
        $session = $this->createSession($actor, $this->ago(600));
        $response = $this->send('DELETE', LoginSessionsTest::LIST . '/' . $session->ID, null, 'error');
        $this->assertStatus(204, $response);
        $this->assertSame('', (string) $response->getBody());
        $this->assertNull(LoginSession::get()->byID($session->ID));
        $this->assertNotNull(LoginSession::get()->byID($this->session()->get('activeLoginSession')));
    }

    public function testRefusedMissingAndNonNumericSessionsGiveOneNotFoundBodyAndRemoveNothing(): void
    {
        $other = $this->createSession($this->plain, $this->ago(60));
        $this->logInAsRole('administrator');
        $refused = $this->send('DELETE', LoginSessionsTest::LIST . '/' . $other->ID, null, 'error');
        $this->assertSingleError(404, 'not_found', $refused);
        $missing = $this->send(
            'DELETE',
            LoginSessionsTest::LIST . '/' . (LoginSession::get()->max('ID') + 1000),
            null,
            'error'
        );
        $this->assertSingleError(404, 'not_found', $missing);
        $this->assertSingleError(
            404,
            'not_found',
            $this->send('DELETE', LoginSessionsTest::LIST . '/abc', null, 'error')
        );
        $this->assertSame((string) $refused->getBody(), (string) $missing->getBody());
        $this->assertNotNull(LoginSession::get()->byID($other->ID));
    }

    public function testDeleteWithoutTheCsrfHeaderIsRefused(): void
    {
        $actor = $this->logInAsRole('editor');
        $session = $this->createSession($actor, $this->ago(600));
        $response = $this->apiDelete(LoginSessionsTest::LIST . '/' . $session->ID, 'error');
        $this->assertSingleError(403, 'invalid_csrf_token', $response);
        $this->assertNotNull(LoginSession::get()->byID($session->ID));
    }

    public static function provideNoOtherRouteBelowLoginSessionsExists(): array
    {
        return [
            'read one' => ['method' => 'GET', 'path' => '/{s}', 'body' => null],
            'patch one' => ['method' => 'PATCH', 'path' => '/{s}', 'body' => ['IPAddress' => '198.51.100.1']],
            'create' => ['method' => 'POST', 'path' => '', 'body' => ['MemberID' => 0]],
            'put one' => ['method' => 'PUT', 'path' => '/{s}', 'body' => []],
            'delete the collection' => ['method' => 'DELETE', 'path' => '', 'body' => null],
            'delete below a session' => ['method' => 'DELETE', 'path' => '/{s}/x', 'body' => null],
            'revoke all action' => ['method' => 'POST', 'path' => ':revoke-all', 'body' => []],
        ];
    }

    #[DataProvider('provideNoOtherRouteBelowLoginSessionsExists')]
    public function testNoOtherRouteBelowLoginSessionsExists(string $method, string $path, ?array $body): void
    {
        $actor = $this->logInAsRole('editor');
        $session = $this->createSession($actor, $this->ago(600));
        $count = LoginSession::get()->filter('MemberID', $actor->ID)->count();
        $response = $this->send(
            $method,
            LoginSessionsTest::LIST . str_replace('{s}', (string) $session->ID, $path),
            $body,
            'error'
        );
        $this->assertSingleError(404, 'not_found', $response);
        $this->assertSame('192.0.2.1', LoginSession::get()->byID($session->ID)->IPAddress);
        $this->assertSame($count, LoginSession::get()->filter('MemberID', $actor->ID)->count());
    }

    public static function provideOwnMemberFormServesLoginSessionsAsAStructuralLayoutEntry(): array
    {
        return [
            'administrator' => ['role' => 'administrator'],
            'editor' => ['role' => 'editor'],
        ];
    }

    #[DataProvider('provideOwnMemberFormServesLoginSessionsAsAStructuralLayoutEntry')]
    public function testOwnMemberFormServesLoginSessionsAsAStructuralLayoutEntry(string $role): void
    {
        $actor = $this->logInAsRole($role);
        $fields = $this->loginSessionFields($actor);
        $this->assertCount(1, $fields);
        $this->assertSame('Structural', $fields[0]['schemaType']);
        $layout = $fields[0]['data']['layout'];
        $this->assertSame(['member'], array_keys($layout));
        $this->assertIsInt($layout['member']);
        $this->assertEquals($actor->ID, $layout['member']);
        $this->assertArrayNotHasKey('unsupported', $fields[0]['data']);
        $this->assertNotSame('ApiUnsupportedField', $fields[0]['component'] ?? null);
    }

    public function testAnotherMembersFormHasNoLoginSessionsEntryUnlessTheModelLetsTheUserViewASession(): void
    {
        $this->createSession($this->plain, $this->ago(60));
        $this->logInAsRole('administrator');
        $this->assertSame([], $this->loginSessionFields($this->plain));
        ViewEverySession::setOn(true);
        $fields = $this->loginSessionFields($this->plain);
        $this->assertCount(1, $fields);
        $this->assertSame('Structural', $fields[0]['schemaType']);
        $this->assertEquals($this->plain->ID, $fields[0]['data']['layout']['member']);
    }

    public function testMemberRecordHasNoLoginSessionsKeyAndAWriteNamingItIsRefused(): void
    {
        $actor = $this->logInAsRole('administrator');
        $this->activateSudoMode();
        $count = LoginSession::get()->filter('MemberID', $actor->ID)->count();
        $url = SecurityApiTestCase::ROOT . 'members/' . $actor->ID;
        $record = $this->send('GET', $url);
        $this->assertStatus(200, $record);
        $this->assertArrayNotHasKey('LoginSessions', $this->decode($record));
        $patch = $this->send('PATCH', $url, ['FirstName' => 'Changed', 'LoginSessions' => []]);
        $this->assertSingleError(422, 'field_not_writable', $patch, 'LoginSessions');
        $this->assertSame($actor->FirstName, Member::get()->byID($actor->ID)->FirstName);
        $this->assertSame($count, LoginSession::get()->filter('MemberID', $actor->ID)->count());
    }
}
