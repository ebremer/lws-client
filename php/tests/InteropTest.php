<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Tests;

use Ebremer\Lws\Access\AccessGrant;
use Ebremer\Lws\Access\AccessPolicy;
use Ebremer\Lws\Access\AccessRequest;
use Ebremer\Lws\Access\AccessTarget;
use Ebremer\Lws\Access\Constraint;
use Ebremer\Lws\Access\Permission;
use Ebremer\Lws\Auth\SelfSignedCredentials;
use Ebremer\Lws\Auth\SigningKey;
use Ebremer\Lws\Auth\TokenExchangeAuthenticator;
use Ebremer\Lws\Exception\ConflictException;
use Ebremer\Lws\Exception\NotFoundException;
use Ebremer\Lws\Exception\PreconditionFailedException;
use Ebremer\Lws\Json\Json;
use Ebremer\Lws\Json\JsonPatch;
use Ebremer\Lws\Json\JsonPointer;
use Ebremer\Lws\LwsClient;
use Ebremer\Lws\Model\TypeQuery;
use Ebremer\Lws\Notification\WebhookSubscriptionRequest;
use Ebremer\Lws\Notification\WebhookVerifier;
use Ebremer\Lws\ServiceType;
use Ebremer\Lws\Vocabulary;
use PHPUnit\Framework\TestCase;

/**
 * The cross-language interop scenario (conformance/scenario.md) against the mock server, over the real
 * {@see \Ebremer\Lws\Http\CurlTransport}. Skipped unless `LWS_TEST_SERVER` is set to its base URL.
 */
final class InteropTest extends TestCase
{
    public function testScenario(): void
    {
        $server = getenv('LWS_TEST_SERVER');
        if ($server === false || $server === '') {
            self::markTestSkipped('LWS_TEST_SERVER is not set');
        }
        $base = rtrim($server, '/');
        $person = 'https://schema.org/Person';
        $title = 'http://purl.org/dc/terms/title';

        // 1. Authenticate and discover.
        $me = SelfSignedCredentials::didKey(SigningKey::generateP256());
        $client = new LwsClient(authenticator: new TokenExchangeAuthenticator($me));
        $storage = $client->discoverStorage("$base/root/");
        self::assertSame("$base/root/", $storage->storageRoot());
        foreach (['notificationService', 'accessRequestService', 'accessGrantService', 'typeIndexService', 'typeSearchService'] as $s) {
            self::assertNotNull($storage->$s(), $s);
        }
        $move = $storage->moveCapability();
        self::assertNotNull($move);
        self::assertSame([true, true, false], [$move->movesDataResources(), $move->movesContainers(), $move->preservesIdentifier]);
        self::assertTrue($storage->exposedMetadataCapability()?->exposes($title), 'ExposedMetadata capability');
        self::assertContains(Vocabulary::SPEC_CORE, $storage->service('StorageRoot')?->conformsTo() ?? []);
        self::assertContains(Vocabulary::SPEC_CORE, $move->conformsTo);
        self::assertContains(Vocabulary::SPEC_WEBHOOK, $storage->notificationService()?->conformsTo() ?? []);
        $root = $storage->storageRoot();

        // 2. A container for this run.
        $c = $client->createContainer($root, slug: 'interop-php-' . (int) (microtime(true) * 1000))->location;

        // 3, 4. Create and read text.
        $h = $client->createText($c, 'Hello, LWS!', slug: 'hello.txt')->location;
        $read = $client->read($h);
        self::assertSame('Hello, LWS!', $read->text());
        $etag = $read->etag;
        self::assertNotNull($etag);
        self::assertTrue($read->metadata->isDataResource());
        self::assertSame($c, $read->metadata->parent);
        self::assertNotNull($read->metadata->linkset);
        self::assertNotNull($read->metadata->describedBy);
        self::assertSame("$base/", $read->metadata->storage);

        // 5. Conditional read.
        self::assertTrue($client->read($h, ifNoneMatch: $etag)->notModified);

        // 6. Update with If-Match; the old ETag then fails.
        $client->update($h, 'Hello again', 'text/plain', ifMatch: $etag);
        try {
            $client->update($h, 'stale', 'text/plain', ifMatch: $etag);
            self::fail('No 412');
        } catch (PreconditionFailedException) {
            self::addToAssertionCount(1);
        }

        // 7. Create JSON with a type, patch it.
        $p = $client->createJson($c, ['name' => 'Alice', 'age' => 30], slug: 'profile.json', types: [$person])->location;
        $client->patch($p, (new JsonPatch())->replace('/age', 31)->add('/city', 'Boston'));
        self::assertSame(['name' => 'Alice', 'age' => 31, 'city' => 'Boston'], $client->read($p)->json());

        // 8. Linkset: add a license to the resource's context (the first); then the description resource.
        $doc = $client->readLinkset($p);
        $license = 'https://creativecommons.org/licenses/by/4.0/';
        $client->patchLinkset($doc->url, (new JsonPatch())->add(JsonPointer::fromSegments('linkset', '0', 'license'), [['href' => $license]]), ifMatch: $doc->etag);
        self::assertContains($license, $client->readLinkset($p)->linkset->hrefs('license'));
        self::assertSame($license, $client->head($p)->link('license')?->href);
        $description = $client->descriptionUrl($h);
        self::assertSame($read->metadata->describedBy, $description);
        $client->update($description, "<$h> <$title> \"Greeting\" .\n", 'text/turtle');
        $d = $client->readDescription($h);
        self::assertStringStartsWith('text/turtle', (string) $d->contentType);
        self::assertStringContainsString('Greeting', $d->text());

        // 9. Pagination: eight members.
        for ($i = 0; $i < 6; $i++) {
            $client->createText($c, "item $i", slug: "item-$i.txt");
        }
        $page = $client->readContainer($c);
        self::assertSame(8, $page->totalItems);
        self::assertNotNull($page->next);
        $listed = $client->listContainer($c)->toArray();
        $ids = array_map(static fn ($item): string => $item->id, $listed);
        self::assertCount(8, $ids);
        self::assertContains($h, $ids);
        self::assertContains($p, $ids);
        $hello = array_values(array_filter($listed, static fn ($item): bool => $item->id === $h));
        self::assertSame('Greeting', ($hello[0] ?? null)?->property($title), 'exposed metadata');

        // 10. Type index and search.
        $typeIndex = $storage->typeIndexService()->serviceEndpoint ?? '';
        $typeSearch = $storage->typeSearchService()->serviceEndpoint ?? '';
        self::assertContains($person, $client->listTypes($typeIndex)->toArray());
        self::assertContains($p, array_map(static fn ($item): string => $item->id, $client->searchAll($typeSearch, TypeQuery::create()->allOf($person))->toArray()));
        self::assertContains('application/lws-query+json', $client->acceptedQueryFormats($typeSearch));

        // 11. Notifications, with a local inbox.
        $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($listener, (string) $errstr);
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($listener, false), ':'), 1);
        $inbox = "http://127.0.0.1:$port/inbox";
        $service = $storage->service(ServiceType::NOTIFICATION);
        self::assertNotNull($service);
        $subscription = $client->subscribe($service, new WebhookSubscriptionRequest([$c], $inbox));
        $client->update($h, 'Hello, notifications', 'text/plain');
        [$method, $headers, $body] = self::receive($listener, 5.0);
        fclose($listener);
        $verified = (new WebhookVerifier(client: $client, trustedStorages: ["$base/"]))->verify($method, $inbox, $headers, $body);
        $update = array_values(array_filter($verified->notification->activities, static fn ($a): bool => $a->isUpdate()));
        self::assertNotEmpty($update);
        self::assertSame($h, $update[0]->object->id);
        $listed = array_map(static fn ($item): string => $item->id, $client->listSubscriptions($service->serviceEndpoint)->toArray());
        self::assertContains($subscription->url, $listed);
        $client->unsubscribe($subscription->url);

        // 12. Access requests and grants.
        // ODRL policies (the LWS ODRL Access Profile): one permission on the asset collection of C.
        $purpose = [Constraint::purpose('https://purpose.example/interop')];
        $requested = new Permission(['read'], $me->agent, [AccessTarget::collection($c)], $purpose);
        $requests = $storage->accessRequestService()->serviceEndpoint ?? '';
        $grants = $storage->accessGrantService()->serviceEndpoint ?? '';
        $requestUrl = $client->requestAccess($requests, AccessRequest::create("$base/", [new AccessPolicy([$requested])]));
        $got = $client->getAccessRequest($requestUrl);
        self::assertSame("$base/", $got->storage);
        self::assertSame(Vocabulary::ODRL_PROFILE, $got->access[0]->profile);
        self::assertSame($me->agent, $got->access[0]->permissions[0]->assignee);
        self::assertSame($c, $got->access[0]->permissions[0]->targets[0]->source);
        self::assertContains($requestUrl, array_map(static fn ($item): string => $item->id, $client->listAccessRequests($requests)->toArray()));
        $granted = new Permission(['read'], $me->agent, [AccessTarget::collection($c)], $purpose, $me->agent);
        $grantUrl = $client->grantAccess($grants, AccessGrant::create("$base/", [new AccessPolicy([$granted])]));
        $grant = $client->getAccessGrant($grantUrl);
        self::assertSame(['Agreement'], $grant->access[0]->types);
        self::assertSame(['read'], $grant->access[0]->permissions[0]->actions);
        $client->revokeAccessGrant($grantUrl);
        $client->cancelAccessRequest($requestUrl);

        // 13. Move, under the new identifier the storage gives the resource.
        $archive = $client->createContainer($c, slug: 'archive')->location;
        $m = $client->createText($c, 'Move me', slug: 'move-me.txt')->location;
        $moved = $client->move($m, $archive);
        self::assertSame($archive . 'move-me.txt', $moved->location);
        self::assertFalse($moved->identifierPreserved);
        self::assertSame($moved->location . '.meta', $moved->linkset);
        self::assertSame('Move me', $client->read($moved->location)->text());
        self::assertContains($moved->location, array_map(static fn ($item): string => $item->id, $client->listContainer($archive)->toArray()));
        self::assertNotContains($m, array_map(static fn ($item): string => $item->id, $client->listContainer($c)->toArray()));
        try {
            $client->move($c, $archive);
            self::fail('Moved a container into its own descendant');
        } catch (ConflictException) {
            self::addToAssertionCount(1);
        }

        // 14. Delete.
        try {
            $client->delete($c);
            self::fail('Deleted a non-empty container');
        } catch (ConflictException) {
            self::addToAssertionCount(1);
        }
        $client->delete($c, recursive: true);
        $this->expectException(NotFoundException::class);
        $client->read($h);
    }

    /**
     * Accepts one request on the inbox and answers it `204`.
     *
     * @param resource $listener
     * @return array{0: string, 1: list<array{0: string, 1: string}>, 2: string}
     */
    private static function receive($listener, float $timeout): array
    {
        $connection = @stream_socket_accept($listener, $timeout);
        self::assertNotFalse($connection, 'No notification within 5 seconds');
        stream_set_timeout($connection, 5);
        $head = '';
        while (!str_contains($head, "\r\n\r\n") && !feof($connection)) {
            $head .= (string) fread($connection, 1);
        }
        $lines = explode("\r\n", rtrim($head));
        $method = explode(' ', (string) array_shift($lines))[0];
        $headers = [];
        $length = 0;
        foreach ($lines as $line) {
            [$name, $value] = array_map('trim', explode(':', $line, 2)) + [1 => ''];
            $headers[] = [$name, $value];
            if (strcasecmp($name, 'content-length') === 0) {
                $length = (int) $value;
            }
        }
        $body = '';
        while (strlen($body) < $length && !feof($connection)) {
            $body .= (string) fread($connection, max(1, $length - strlen($body)));
        }
        fwrite($connection, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        fclose($connection);
        Json::decode($body);
        return [$method, $headers, $body];
    }
}
