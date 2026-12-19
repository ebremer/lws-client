<?php
// SPDX-License-Identifier: MIT
declare(strict_types=1);

namespace Ebremer\Lws\Tests;

use Ebremer\Lws\Access\AccessDocument;
use Ebremer\Lws\Access\AccessGrant;
use Ebremer\Lws\Access\AccessPolicy;
use Ebremer\Lws\Access\AccessRequest;
use Ebremer\Lws\Access\AccessTarget;
use Ebremer\Lws\Access\Constraint;
use Ebremer\Lws\Access\Permission;
use Ebremer\Lws\Auth\AccessToken;
use Ebremer\Lws\Auth\AuthorizationServerMetadata;
use Ebremer\Lws\Auth\ProtectedResourceMetadata;
use Ebremer\Lws\Exception\ConflictException;
use Ebremer\Lws\Exception\HttpException;
use Ebremer\Lws\Exception\ProtocolException;
use Ebremer\Lws\Http\Headers;
use Ebremer\Lws\Internal\Url;
use Ebremer\Lws\Json\Json;
use Ebremer\Lws\Model\ContainedResource;
use Ebremer\Lws\Model\ContainerPage;
use Ebremer\Lws\Model\ExposedMetadataCapability;
use Ebremer\Lws\Model\Linkset;
use Ebremer\Lws\Model\LinksetDocument;
use Ebremer\Lws\Model\LinkTarget;
use Ebremer\Lws\Model\MoveCapability;
use Ebremer\Lws\Model\MoveResult;
use Ebremer\Lws\Model\ResourceMetadata;
use Ebremer\Lws\Model\StorageDescription;
use Ebremer\Lws\Model\TypeIndexPage;
use Ebremer\Lws\Notification\Notification;
use Ebremer\Lws\Notification\Subscription;
use Ebremer\Lws\Notification\WebhookSubscriptionRequest;
use Ebremer\Lws\Tests\Support\Fixtures;
use Ebremer\Lws\Vocabulary;
use PHPUnit\Framework\TestCase;

/** The shared fixtures for response models. */
final class ModelFixtureTest extends TestCase
{
    /** @param array<string, mixed> $headers */
    private static function metadata(string $url, int $status, array $headers): ResourceMetadata
    {
        return new ResourceMetadata($url, $status, new Headers($headers));
    }

    /** The fixture body as the client would decode it from the wire. */
    private static function wire(mixed $body): mixed
    {
        return Json::decode(json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }

    public function testStorageDescriptionFixture(): void
    {
        $f = Fixtures::load('responses/storage-description.json');
        $sd = StorageDescription::parse(self::wire($f['body']), $f['url']);
        $e = $f['expected'];
        self::assertSame($e['id'], $sd->id);
        self::assertSame($e['types'], $sd->types);
        self::assertSame($e['storageRoot'], $sd->storageRoot());
        self::assertSame($e['notificationService'], $sd->notificationService()?->serviceEndpoint);
        self::assertSame($e['notificationSubscriptionTypes'], $sd->notificationService()?->subscriptionTypes());
        self::assertSame($e['typeIndexService'], $sd->typeIndexService()?->serviceEndpoint);
        self::assertSame($e['typeSearchService'], $sd->typeSearchService()?->serviceEndpoint);
        self::assertSame($e['accessRequestService'], $sd->accessRequestService()?->serviceEndpoint);
        self::assertSame($e['accessGrantService'], $sd->accessGrantService()?->serviceEndpoint);
        self::assertCount($e['serviceCount'], $sd->services);
        self::assertSame($e['capabilityTypes'], array_map(static fn ($c): string => $c->types[0], $sd->capabilities));
        $custom = $sd->service($e['customService']['type']);
        self::assertNotNull($custom);
        self::assertSame($e['customService']['id'], $custom->id);
        self::assertSame($e['customService']['serviceEndpoint'], $custom->serviceEndpoint);
        self::assertNotNull($sd->capability('https://feature.example/PatchSupport'));
        self::assertTrue($sd->hasType('https://www.w3.org/ns/lws#Storage'));
        self::assertMoveCapability($e['moveCapability'], $sd->moveCapability());
        self::assertExposedMetadataCapability($e['exposedMetadataCapability'], $sd->exposedMetadataCapability());
        self::assertConformsTo($e['conformsTo'], $sd, 'body');
        self::assertSame([Vocabulary::SPEC_CORE], $sd->service('StorageRoot')?->conformsTo());
        self::assertSame([Vocabulary::SPEC_WEBHOOK], $sd->notificationService()?->conformsTo());
    }

    public function testSpecificationVersions(): void
    {
        $f = Fixtures::load('responses/storage-description.json');
        foreach ($f['specificationVersions'] as $c) {
            $body = ['id' => 'https://storage.example/', 'type' => 'Storage', 'service' => $c['service']];
            if ($c['capability'] !== null) {
                $body['capability'] = $c['capability'];
            }
            $sd = StorageDescription::parse(self::wire($body));
            $e = $c['expected'];
            self::assertCount($e['serviceCount'], $sd->services, $c['name']);
            try {
                self::assertSame($e['storageRoot'], $sd->storageRoot(), $c['name']);
            } catch (ProtocolException) {
                self::assertNull($e['storageRoot'], $c['name']);
            }
            self::assertConformsTo($e['conformsTo'], $sd, $c['name']);
        }
    }

    /** @param array<string, mixed> $expected */
    private static function assertConformsTo(array $expected, StorageDescription $sd, string $name): void
    {
        foreach ($expected['services'] as $type => $uris) {
            self::assertSame($uris, $sd->service($type)?->conformsTo(), "$name: $type");
        }
        foreach ($expected['capabilities'] as $type => $uris) {
            self::assertSame($uris, $sd->capability($type)?->conformsTo(), "$name: $type");
        }
        self::assertSame($expected['moveCapability'], $sd->moveCapability()?->conformsTo, $name);
        self::assertSame($expected['exposedMetadataCapability'], $sd->exposedMetadataCapability()?->conformsTo, $name);
    }

    /** @param ?array<string, mixed> $expected */
    private static function assertExposedMetadataCapability(?array $expected, ?ExposedMetadataCapability $exposed): void
    {
        if ($expected === null) {
            self::assertNull($exposed);
            return;
        }
        self::assertNotNull($exposed);
        self::assertSame($expected['properties'], $exposed->properties);
        if ($expected['exposes'] !== null) {
            self::assertTrue($exposed->exposes($expected['exposes']), $expected['exposes']);
        }
        self::assertFalse($exposed->exposes($expected['notExposed']), $expected['notExposed']);
    }

    public function testExposedMetadataCapabilities(): void
    {
        $f = Fixtures::load('responses/storage-description.json');
        foreach ($f['exposedMetadataCapabilities'] as $c) {
            $body = $f['body'];
            unset($body['capability']);
            if ($c['capability'] !== null) {
                $body['capability'] = $c['capability'];
            }
            $sd = StorageDescription::parse(self::wire($body), $f['url']);
            self::assertExposedMetadataCapability($c['expected'], $sd->exposedMetadataCapability());
            if ($c['expected'] !== null) {
                self::assertSame($sd->capability('ExposedMetadata')?->raw, $sd->exposedMetadataCapability()?->raw, $c['name']);
            }
        }
    }

    /** @param ?array<string, mixed> $expected */
    private static function assertMoveCapability(?array $expected, ?MoveCapability $move): void
    {
        if ($expected === null) {
            self::assertNull($move);
            return;
        }
        self::assertNotNull($move);
        self::assertSame([$expected['appliesTo'], $expected['preservesIdentifier'], $expected['movesDataResources'], $expected['movesContainers']],
            [$move->appliesTo, $move->preservesIdentifier, $move->movesDataResources(), $move->movesContainers()]);
    }

    public function testMoveCapabilities(): void
    {
        $f = Fixtures::load('responses/storage-description.json');
        foreach ($f['moveCapabilities'] as $c) {
            $body = $f['body'];
            unset($body['capability']);
            if ($c['capability'] !== null) {
                $body['capability'] = $c['capability'];
            }
            self::assertMoveCapability($c['expected'], StorageDescription::parse(self::wire($body), $f['url'])->moveCapability());
        }
    }

    public function testStorageDescriptionInvalid(): void
    {
        $invalid = Fixtures::load('responses/storage-description.json')['invalid'];
        try {
            StorageDescription::parse(self::wire($invalid['notStorage']));
            self::fail('Accepted a document that is not a Storage');
        } catch (ProtocolException) {
            self::addToAssertionCount(1);
        }
        $sd = StorageDescription::parse(self::wire($invalid['noRoot']));
        $this->expectException(ProtocolException::class);
        $sd->storageRoot();
    }

    public function testContainerPageFixture(): void
    {
        $f = Fixtures::load('responses/container-page.json');
        $page = ContainerPage::parse(self::wire($f['body']), self::metadata($f['url'], $f['status'], $f['headers']));
        $e = $f['expected'];
        self::assertSame($e['id'], $page->id);
        self::assertSame($e['isContainer'], $page->metadata->isContainer());
        self::assertSame($e['totalItems'], $page->totalItems);
        self::assertSame($e['etag'], $page->etag);
        self::assertSame($e['linkset'], $page->metadata->linkset);
        self::assertSame($e['parent'], $page->metadata->parent);
        self::assertSame($e['storage'], $page->metadata->storage);
        self::assertSame([$e['first'], $e['next'], $e['prev'], $e['last']], [$page->first, $page->next, $page->prev, $page->last]);
        self::assertCount(count($e['items']), $page->items);
        foreach ($e['items'] as $i => $x) {
            $item = $page->items[$i];
            self::assertSame($x['id'], $item->id);
            self::assertSame($x['isContainer'], $item->isContainer());
            self::assertSame($x['isDataResource'], $item->isDataResource());
            self::assertSame($x['format'], $item->format);
            self::assertSame($x['size'], $item->size);
            self::assertSame($x['representations'], array_map(
                static fn ($r): array => ['format' => $r->format, 'size' => $r->size],
                $item->representations,
            ));
            self::assertSame($x['types'], $item->types);
            if (array_key_exists('modified', $x)) {
                self::assertSame($x['modified'], $item->modified?->format('Y-m-d\TH:i:s\Z'));
            }
            if (isset($x['modifiedRaw'])) {
                self::assertSame($x['modifiedRaw'], $item->modifiedRaw);
            }
            if (isset($x['hasType'])) {
                self::assertTrue($item->hasType($x['hasType']));
            }
            self::assertSame($x['properties'], $item->properties, $x['id']);
            foreach ($x['properties'] as $iri => $value) {
                self::assertSame($value, $item->property($iri), $iri);
            }
            self::assertNull($item->property('http://purl.org/dc/terms/description'));
        }
        // A page body that is not a page.
        $this->expectException(ProtocolException::class);
        ContainerPage::parse(self::wire(['items' => 'nope']), self::metadata($f['url'], 200, []));
    }

    public function testContainedResourceDates(): void
    {
        $item = ContainedResource::parse(['id' => 'x', 'modified' => '2026-10-07T12:00:00.250+02:00', 'type' => 'Container'], 'https://s.example/');
        self::assertSame('https://s.example/x', $item->id);
        self::assertSame('2026-10-07T10:00:00.250000Z', $item->modified?->format('Y-m-d\TH:i:s.u\Z'));
        self::assertSame(['Container'], $item->types);
        self::assertTrue($item->isContainer());
        self::assertNull(ContainedResource::parse(['id' => 'y', 'modified' => '2026-02-30T00:00:00Z'], 'https://s.example/')->modified);
        $this->expectException(ProtocolException::class);
        ContainedResource::parse(['type' => 'DataResource'], 'https://s.example/');
    }

    public function testLinksetFixture(): void
    {
        $f = Fixtures::load('responses/linkset.json');
        $body = Fixtures::text('responses/linkset.json');
        $raw = Json::decode($body);
        self::assertIsArray($raw);
        $doc = new LinksetDocument($f['url'], Linkset::parse($raw['body']), self::metadata($f['url'], $f['status'], $f['headers']));
        $e = $f['expected'];
        self::assertSame($e['url'], $doc->url);
        self::assertSame($e['etag'], $doc->etag);
        self::assertSame($e['allow'], $doc->allow);
        self::assertSame($e['acceptPatch'], $doc->acceptPatch);
        self::assertTrue($doc->supportsPut());
        self::assertCount($e['contexts'], $doc->linkset->contexts);
        self::assertSame($e['anchor'], $doc->linkset->contexts[0]->anchor);
        self::assertCount($e['linkCount'], $doc->linkset);
        self::assertCount($e['linkCount'], $doc->linkset->links());
        self::assertCount($e['linkCount'], $doc->links());
        foreach ($e['targets'] as $rel => $targets) {
            self::assertSame($targets, $doc->linkset->hrefs($rel));
        }
        // Lossless round trip, member order and the hreflang / title* members included.
        $original = Json::encode($raw['body']);
        self::assertSame($original, $doc->linkset->encode());
        $op = $e['afterAdd']['operation'];
        $doc->linkset->add($op['anchor'], $op['rel'], $op['href']);
        self::assertSame($e['afterAdd']['licenseTargets'], $doc->linkset->hrefs('license', $op['anchor']));
        self::assertSame(1, $doc->linkset->remove($op['anchor'], 'license', $op['href']));
        self::assertSame($original, $doc->linkset->encode());
        $links = $doc->linkset->links();
        self::assertSame($op['anchor'], $links[0]->anchor());
        self::assertSame('application/linkset+json', $links[0]->type());
        self::assertSame('Bob', $doc->linkset->targets('https://example.org/rel/reviewer')[0]->attribute('title'));
        self::assertSame(2, $doc->linkset->remove($op['anchor'], 'https://example.org/rel/reviewer'));
        self::assertSame([], $doc->linkset->hrefs('https://example.org/rel/reviewer'));
        $fresh = (new Linkset())->add('https://s.example/a', 'http://www.w3.org/ns/ldp#constrainedBy', 'https://s.example/shape', ['type' => 'text/turtle']);
        self::assertSame('{"linkset":[{"anchor":"https://s.example/a","http://www.w3.org/ns/ldp#constrainedBy":[{"href":"https://s.example/shape","type":"text/turtle"}]}]}', $fresh->encode());
        self::assertEquals(new LinkTarget('x', ['href' => 'ignored', 'type' => 't']), new LinkTarget('x', ['type' => 't']));
        $this->expectException(ProtocolException::class);
        Linkset::parse('{"nolinkset": []}');
    }

    public function testLinksetLinksResolveAgainstTheLinksetUrl(): void
    {
        $linkset = Linkset::parse(['linkset' => [
            ['anchor' => '/bob/album/photo.jpg', 'license' => [['href' => 'license.html']]],
            ['license' => [['href' => '../terms.html']]],
        ]]);
        $url = 'https://s.example/alice/notes/list.txt.meta';
        $doc = new LinksetDocument($url, $linkset, self::metadata($url, 200, []));
        $flat = static fn ($links): array => array_map(static fn ($l): array => [$l->href, $l->anchor()], $links);
        // Against the linkset's URL, never against the anchor (which would give /bob/album/license.html).
        self::assertSame([
            ['https://s.example/alice/notes/license.html', 'https://s.example/bob/album/photo.jpg'],
            ['https://s.example/alice/terms.html', null],
        ], $flat($doc->links()));
        self::assertSame($flat($doc->links()), $flat($linkset->links($url)));
        // Without the linkset's URL, relative references stay as written.
        self::assertSame([['license.html', '/bob/album/photo.jpg'], ['../terms.html', null]], $flat($linkset->links()));
    }

    public function testNotificationFixture(): void
    {
        $f = Fixtures::load('responses/notification.json');
        foreach (['single', 'batch', 'move'] as $key) {
            $n = Notification::parse(self::wire($f[$key]));
            $e = $f[$key . 'Expected'];
            self::assertSame($e['storage'], $n->storage);
            self::assertCount(count($e['activities']), $n->activities);
            foreach ($e['activities'] as $i => $x) {
                $a = $n->activities[$i];
                self::assertSame($x['id'], $a->id);
                self::assertSame($x['types'], $a->types);
                self::assertSame($x['objectId'], $a->object->id);
                foreach (['isCreate', 'isUpdate', 'isDelete', 'isMove'] as $flag) {
                    if (isset($x[$flag])) {
                        self::assertSame($x[$flag], $a->$flag());
                    }
                }
                if (isset($x['objectTypes'])) {
                    self::assertSame($x['objectTypes'], $a->object->types);
                }
                foreach (['origin', 'target', 'actor'] as $name) {
                    if (isset($x[$name])) {
                        self::assertSame($x[$name], $a->$name);
                    }
                }
                if (isset($x['published'])) {
                    self::assertSame($x['published'], $a->publishedRaw);
                    self::assertNotNull($a->published);
                }
            }
        }
        self::assertCount(0, Notification::parse('{"type":"Notification","storage":"https://s.example/","activity":[]}')->activities);
        $this->expectException(ProtocolException::class);
        Notification::parse(self::wire($f['invalid']));
    }

    /**
     * The first policy and its first permission, in the shape of the fixture's expectations.
     *
     * @return array<string, mixed>
     */
    private static function describeAccess(AccessDocument $doc): array
    {
        $policy = $doc->access[0];
        $permission = $policy->permissions[0];
        return [
            'id' => $doc->id,
            'types' => $doc->types,
            'storage' => $doc->storage,
            'inbox' => $doc->inbox,
            'policyTypes' => $policy->types,
            'uid' => $policy->uid,
            'profile' => $policy->profile,
            'actions' => $permission->actions,
            'assignee' => $permission->assignee,
            'assigner' => $permission->assigner,
            'targets' => array_map(static fn (AccessTarget $t): array => [
                'collection' => $t->isCollection(),
                'resource' => $t->resource,
                'source' => $t->source,
                'refinements' => array_map(static fn (Constraint $r): array => [$r->leftOperand, $r->operator], $t->refinements),
            ], $permission->targets),
            'constraints' => array_map(static fn (Constraint $c): array => [$c->leftOperand, $c->operator], $permission->constraints),
        ];
    }

    public function testAccessFixture(): void
    {
        $f = Fixtures::load('responses/access.json');
        $request = AccessRequest::parse(self::wire($f['request']));
        self::assertSame($f['expected']['request'], self::describeAccess($request));
        self::assertEquals($f['request'], $request->toJson());
        self::assertSame(Json::encode(self::wire($f['request'])), Json::encode($request->document()));
        $grant = AccessGrant::parse(Json::encode($f['grant']));
        self::assertSame($f['expected']['grant'], self::describeAccess($grant));
        self::assertEquals($f['grant'], $grant->toJson());
        self::assertSame(['image/jpeg', 'image/png'], $grant->access[0]->permissions[0]->targets[1]->refinements[0]->rightOperand);

        // A request of the drafts before 15 December 2026, read as one permission, and written again in the new shape.
        $earlier = AccessRequest::parse(self::wire($f['earlierDrafts']['request']));
        self::assertSame($f['earlierDrafts']['expected'], self::describeAccess($earlier));
        $written = $earlier->toJson();
        self::assertSame(['Request'], $written['access'][0]['type']);
        self::assertSame(Vocabulary::ODRL_PROFILE, $written['access'][0]['profile']);
        self::assertCount(1, $written['access'][0]['permission']);

        $built = AccessRequest::create('https://storage.example/', [
            new AccessPolicy([
                new Permission(['read', 'create'], 'https://id.example/agent', [AccessTarget::collection('https://storage.example/root/projects/')], [
                    Constraint::purpose('https://purpose.example/collaboration'),
                    Constraint::notAfter('2026-06-09T10:00:00Z'),
                ]),
            ], 'https://id.example/agent/requests/1#policy'),
        ], 'https://id.example/agent/inbox/');
        self::assertEquals($f['request'], $built->toJson());
        self::assertNull($built->raw);
        foreach ([
            static fn () => AccessGrant::parse(self::wire($f['request'])),
            static fn () => AccessRequest::parse(['type' => 'AccessRequest', 'storage' => 'https://s.example/']),
            static fn () => AccessRequest::parse(['type' => 'AccessRequest', 'storage' => 'https://s.example/', 'access' => [['action' => ['read']]]]),
            static fn () => AccessRequest::parse(['type' => 'AccessRequest', 'storage' => 'https://s.example/', 'access' => [['type' => ['Request'], 'permission' => []]]]),
        ] as $bad) {
            try {
                $bad();
                self::fail('Accepted an invalid access document');
            } catch (ProtocolException) {
                self::addToAssertionCount(1);
            }
        }
        $target = [AccessTarget::resource('https://s.example/a')];
        foreach ([
            static fn () => new Permission([], 'https://id.example/agent', $target),
            static fn () => new Permission(['read'], 'agent', $target),
            static fn () => new AccessPolicy([]),
            static fn () => AccessRequest::create('https://storage.example/', []),
            static fn () => AccessRequest::create('https://s.example/', [new AccessPolicy([new Permission(['read'], 'https://id.example/agent')])]),
            static fn () => AccessGrant::create('https://s.example/', [new AccessPolicy([new Permission(['read'], 'https://id.example/agent', $target)])]),
            static fn () => new AccessTarget(),
            static fn () => new AccessTarget('https://s.example/a', 'https://s.example/'),
            static fn () => AccessTarget::resource('relative/path'),
        ] as $bad) {
            try {
                $bad();
                self::fail('Built an invalid access document');
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        $grantBuilt = AccessGrant::create('https://s.example/', [
            new AccessPolicy([new Permission(['read'], 'https://id.example/agent', $target, [], 'https://id.example/owner')]),
        ]);
        self::assertSame(['Agreement'], $grantBuilt->toJson()['access'][0]['type']);
        self::assertSame('https://s.example/a', $grantBuilt->toJson()['access'][0]['permission'][0]['target']);
    }

    public function testConstraintFactories(): void
    {
        $f = Fixtures::load('responses/access.json');
        foreach ($f['factories'] as $case) {
            $arg = $case['args'][0];
            $constraint = match ($case['factory']) {
                'purpose' => Constraint::purpose($arg),
                'purposeAnyOf' => Constraint::purposeAnyOf(...$arg),
                'client' => Constraint::client($arg),
                'notBefore' => Constraint::notBefore($arg),
                'notAfter' => Constraint::notAfter($arg),
                'format' => Constraint::format($arg),
                'formatAnyOf' => Constraint::formatAnyOf(...$arg),
                'type' => Constraint::type($arg),
                'typeAnyOf' => Constraint::typeAnyOf(...$arg),
                default => self::fail("Unknown factory {$case['factory']}"),
            };
            self::assertSame($case['json'], $constraint->toJson(), $case['factory']);
        }
        self::assertSame(['@value' => '2026-03-09T12:00:00Z', 'type' => 'xsd:dateTime'],
            Constraint::notBefore(new \DateTimeImmutable('2026-03-09T12:00:00Z'))->rightOperand);
        $this->expectException(\InvalidArgumentException::class);
        Constraint::notAfter('tomorrow');
    }

    public function testTypeIndexAndSearchFixture(): void
    {
        $f = Fixtures::load('responses/type-index.json');
        $ti = $f['typeIndex'];
        $page = TypeIndexPage::parse(self::wire($ti['body']), self::metadata($ti['url'], 200, $ti['headers']));
        self::assertSame($ti['expected']['totalItems'], $page->totalItems);
        self::assertSame($ti['expected']['types'], $page->types);
        self::assertSame($ti['expected']['next'], $page->next);
        $se = $f['search'];
        $sp = ContainerPage::parse(self::wire($se['body']), self::metadata($se['url'], 200, $se['headers']));
        self::assertSame($se['expected']['totalItems'], $sp->totalItems);
        self::assertSame($se['expected']['ids'], array_map(static fn ($i): string => $i->id, $sp->items));
        self::assertSame($se['expected']['next'], $sp->next);
        self::assertTrue($sp->items[2]->isContainer());
        self::assertSame(Url::resolve($se['body']['id'] ?? $se['url'], $se['url']), $sp->id);
    }

    public function testOauthFixture(): void
    {
        $f = Fixtures::load('responses/oauth.json');
        foreach ($f['metadataUrls'] as $c) {
            self::assertSame($c['url'], AuthorizationServerMetadata::metadataUrl($c['issuer']));
        }
        foreach ($f['realmChecks'] as $c) {
            self::assertSame($c['contained'], Url::contains($c['realm'], $c['url']), json_encode($c) ?: '');
        }
        foreach ($f['originChecks'] as $c) {
            self::assertSame($c['sameOrigin'], Url::sameOrigin($c['a'], $c['b']), json_encode($c) ?: '');
        }
        foreach ($f['resourceChecks'] as $c) {
            self::assertSame($c['identical'], (new ProtectedResourceMetadata($c['resource'], ['https://as.example']))->describes($c['requested']), json_encode($c) ?: '');
        }
        $now = 1_700_000_000.0;
        $t = AccessToken::fromTokenResponse($f['tokenResponse']['body'], $now);
        self::assertSame($now + $f['tokenResponse']['expectedExpiresIn'], $t->expiresAt);
        self::assertTrue($t->isValid($now, 30));
        self::assertSame((float) $f['tokenResponseNoExpiry']['expectedExp'], AccessToken::fromTokenResponse($f['tokenResponseNoExpiry']['body'], $now)->expiresAt);
        self::assertSame($now + AccessToken::DEFAULT_LIFETIME, AccessToken::fromTokenResponse(['access_token' => 'opaque', 'token_type' => 'bearer'], $now)->expiresAt);
        $md = AuthorizationServerMetadata::parse(self::wire($f['metadata']), 'https://authorization.example/.well-known/lws-configuration');
        self::assertNotSame('', $md->tokenEndpoint);
        self::assertTrue(Url::isHttp($md->tokenEndpoint));
        self::assertNotEmpty($md->raw);
    }

    public function testProtectedResourceMetadataFixture(): void
    {
        $f = Fixtures::load('responses/oauth.json');
        $c = $f['protectedResourceMetadata'];
        $prm = ProtectedResourceMetadata::parse(self::wire($c['body']));
        self::assertSame([$c['expected']['resource'], $c['expected']['authorizationServers']], [$prm->resource, $prm->authorizationServers]);
        self::assertSame('Photos', $prm->raw['resource_name']);
        self::assertTrue($prm->describes($c['expected']['resource']));
        foreach ($f['protectedResourceMetadataInvalid'] as $name => $body) {
            if ($name === 'description') {
                continue;
            }
            try {
                ProtectedResourceMetadata::parse(self::wire($body));
                self::fail("Accepted $name");
            } catch (ProtocolException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testMoveFixture(): void
    {
        $f = Fixtures::load('move.json');
        foreach ($f['patches'] as $c) {
            $doc = new LinksetDocument($c['linksetUrl'], Linkset::parse(self::wire($c['linkset'])), self::metadata($c['linksetUrl'], 200, []));
            try {
                $patch = $doc->movePatch($c['resource'], $c['destination']);
                self::assertNull($c['error'] ?? null, $c['name']);
                self::assertSame($c['expected'], $patch->operations(), $c['name']);
            } catch (ProtocolException) {
                self::assertSame('ProtocolError', $c['error'] ?? null, $c['name']);
            }
        }
        foreach ($f['responses'] as $c) {
            $body = $c['body'] === null ? '' : Json::encode($c['body']);
            $r = MoveResult::fromResponse($c['resource'], self::metadata($c['linksetUrl'], $c['status'], $c['headers']), $body);
            $e = $c['expected'];
            self::assertSame([$c['status'], $e['location'], $e['linkset'], $e['identifierPreserved'], $e['etag']],
                [$r->status, $r->location, $r->linkset, $r->identifierPreserved, $r->etag], $c['name']);
            self::assertSame($c['body'] === null, $r->document === null);
        }
        $this->expectException(ProtocolException::class);
        MoveResult::fromResponse('https://s.example/a', self::metadata('https://s.example/a.meta', 200, []), 'not a linkset');
    }

    public function testProblemDetailsFixture(): void
    {
        $f = Fixtures::load('responses/problem-details.json');
        $e = HttpException::fromResponse($f['status'], 'DELETE', 'https://storage.example/alice/notes/', new Headers($f['headers']), json_encode($f['body']) ?: '');
        self::assertInstanceOf(ConflictException::class, $e);
        self::assertSame(409, $e->status);
        self::assertSame(409, $e->getCode());
        $x = $f['expected'];
        self::assertNotNull($e->problem);
        self::assertSame([$x['type'], $x['title'], $x['detail'], $x['instance']], [$e->problem->type, $e->problem->title, $e->problem->detail, $e->problem->instance]);
        self::assertSame($x['extension'], $e->problem->extensions);
        self::assertStringContainsString('container is not empty', $e->getMessage());
        self::assertStringContainsString('DELETE https://storage.example/alice/notes/', $e->getMessage());
    }

    public function testSubscriptionFixture(): void
    {
        $f = Fixtures::load('responses/subscription.json');
        $request = new WebhookSubscriptionRequest($f['input']['topics'], $f['input']['inbox'], $f['input']['expires']);
        self::assertSame(Json::encode($f['expectedRequestBody']), Json::encode($request->toJson()));
        $sub = Subscription::parse(self::wire($f['response']['body']));
        self::assertSame([$f['expected']['type'], $f['expected']['subscription'], $f['expected']['expires']], [$sub->type, $sub->url, $sub->expiresRaw]);
        self::assertNotNull($sub->expires);
        self::assertSame($f['input']['expires'], (new WebhookSubscriptionRequest($f['input']['topics'], $f['input']['inbox'], new \DateTimeImmutable($f['input']['expires'])))->expires);
        $this->expectException(\InvalidArgumentException::class);
        new WebhookSubscriptionRequest([], $f['input']['inbox']);
    }

    public function testResourceMetadataFixture(): void
    {
        foreach (Fixtures::load('responses/resource-metadata.json')['cases'] as $c) {
            $m = self::metadata($c['url'], $c['status'], $c['headers']);
            $e = $c['expected'];
            $name = $c['name'];
            self::assertSame($e['linkset'], $m->linkset, $name);
            self::assertSame($e['describedBy'], $m->describedBy, $name);
            self::assertSame($e['parent'], $m->parent, $name);
            self::assertSame($e['storage'], $m->storage, $name);
            self::assertSame($e['types'], $m->types, $name);
            self::assertSame($e['isContainer'], $m->isContainer(), $name);
            self::assertSame($e['isDataResource'], $m->isDataResource(), $name);
            self::assertCount($e['linkCount'], $m->links, $name);
            foreach ($e['link'] as $rel => $href) {
                self::assertSame($href, $m->link($rel)?->href, "$name: link($rel)");
            }
            foreach ($e['links'] as $rel => $hrefs) {
                self::assertSame($hrefs, array_map(static fn ($l): string => $l->href, $m->links($rel)), "$name: links($rel)");
            }
        }
    }

    public function testResourceMetadata(): void
    {
        $m = self::metadata('https://s.example/c/a.txt', 200, [
            'ETag' => 'W/"3"',
            'Last-Modified' => 'Tue, 06 Oct 2026 12:00:00 GMT',
            'Content-Type' => 'text/plain; charset=utf-8',
            'Content-Length' => '11',
            'Link' => ['<a.txt.meta>; rel="linkset"; type="application/linkset+json"', '<./>; rel="up"', '</>; rel="https://www.w3.org/ns/lws#storage"',
                '<https://www.w3.org/ns/lws#DataResource>; rel="type"'],
            'Allow' => 'GET, HEAD, PUT',
            'Accept-Patch' => 'application/json-patch+json',
        ]);
        self::assertSame('W/"3"', $m->etag);
        self::assertSame('2026-10-06T12:00:00+00:00', $m->lastModifiedTime()?->format('c'));
        self::assertSame(11, $m->contentLength);
        self::assertSame('https://s.example/c/a.txt.meta', $m->linkset);
        self::assertSame('https://s.example/c/', $m->parent);
        self::assertSame('https://s.example/', $m->storage);
        self::assertTrue($m->isDataResource());
        self::assertFalse($m->isContainer());
        self::assertSame(['GET', 'HEAD', 'PUT'], $m->allow);
        self::assertSame(['application/json-patch+json'], $m->acceptPatch);
        self::assertSame('application/linkset+json', $m->link('linkset')?->type());
        self::assertCount(1, $m->links('up'));
    }
}
