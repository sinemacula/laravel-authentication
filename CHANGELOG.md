# Changelog

## [0.5.0](https://github.com/sinemacula/laravel-authentication/compare/v0.4.0...v0.5.0) (2026-12-30)


### Features

* choose or switch to a principal by its identifier ([#286](https://github.com/sinemacula/laravel-authentication/issues/286)) ([83bc79e](https://github.com/sinemacula/laravel-authentication/commit/83bc79e016b200b697c2cfb817362acf79cbc761))
* report a password reset request ([#287](https://github.com/sinemacula/laravel-authentication/issues/287)) ([3f20fa9](https://github.com/sinemacula/laravel-authentication/commit/3f20fa96b07ba5fa7c0de57e135bd731e693b431))

## [0.4.0](https://github.com/sinemacula/laravel-authentication/compare/v0.3.2...v0.4.0) (2026-12-30)


### Features

* offer a query of an identity's passkeys ([#284](https://github.com/sinemacula/laravel-authentication/issues/284)) ([083c0ac](https://github.com/sinemacula/laravel-authentication/commit/083c0aced8bdc8133b47deb31d075b008abd1bb2))

## [0.3.2](https://github.com/sinemacula/laravel-authentication/compare/v0.3.1...v0.3.2) (2026-12-20)


### Bug Fixes

* build a jwt guard's token service on first use ([#279](https://github.com/sinemacula/laravel-authentication/issues/279)) ([0c9b63d](https://github.com/sinemacula/laravel-authentication/commit/0c9b63ddda973ec12d037b1fb7166d4f767350cf))

## [0.3.1](https://github.com/sinemacula/laravel-authentication/compare/v0.3.0...v0.3.1) (2026-12-08)


### Bug Fixes

* save identifier verifications and changes through the model ([#270](https://github.com/sinemacula/laravel-authentication/issues/270)) ([972d59b](https://github.com/sinemacula/laravel-authentication/commit/972d59b96456e40023081187a3dc9e0a7975e516))

## [0.3.0](https://github.com/sinemacula/laravel-authentication/compare/v0.2.0...v0.3.0) (2026-12-02)


### Features

* let a passkey factor gate refuse a registration before it starts ([#268](https://github.com/sinemacula/laravel-authentication/issues/268)) ([25c9909](https://github.com/sinemacula/laravel-authentication/commit/25c9909103f1eefca3ffb33431283490357c6452))
* let code read the credential a route declares ([#261](https://github.com/sinemacula/laravel-authentication/issues/261)) ([752db6d](https://github.com/sinemacula/laravel-authentication/commit/752db6d8aeeb5361f3bf6cd408712379f310ae96))
* let passkey ceremonies run from a listed Android app ([#267](https://github.com/sinemacula/laravel-authentication/issues/267)) ([d415554](https://github.com/sinemacula/laravel-authentication/commit/d41555437b25ea7e07a07b92dcaaaaf86ab2d3b0))
* step a session up with the factor confirming its enrolment ([#264](https://github.com/sinemacula/laravel-authentication/issues/264)) ([599737c](https://github.com/sinemacula/laravel-authentication/commit/599737cedfe8902a1d91a1cb5d86207dc5f48fc4))


### Bug Fixes

* declare a route's credential before authentication ([#263](https://github.com/sinemacula/laravel-authentication/issues/263)) ([82d5806](https://github.com/sinemacula/laravel-authentication/commit/82d5806de809811a3e0a3cb7c62552299b6e75c8))
* hold a decoded passkey response to the JSON depth limit ([#266](https://github.com/sinemacula/laravel-authentication/issues/266)) ([49f17cc](https://github.com/sinemacula/laravel-authentication/commit/49f17ccbdd358f4b038798c496194f525e4c29da))
* summarise a new passkey or API key under strict models ([#265](https://github.com/sinemacula/laravel-authentication/issues/265)) ([a7a8b39](https://github.com/sinemacula/laravel-authentication/commit/a7a8b39fa9be799b345afce437b40bc01df018ba))

## [0.2.0](https://github.com/sinemacula/laravel-authentication/compare/v0.1.0...v0.2.0) (2026-12-01)


### Features

* add an unrestricted part to requirements ([#258](https://github.com/sinemacula/laravel-authentication/issues/258)) ([5ed1109](https://github.com/sinemacula/laravel-authentication/commit/5ed1109eea6367e435428813f016a1bdf3873da1))
* let a tenant policy refuse the session's first factor ([#259](https://github.com/sinemacula/laravel-authentication/issues/259)) ([fb599f7](https://github.com/sinemacula/laravel-authentication/commit/fb599f7475164910daff4e253a587b61b343fc0a))

## 0.1.0 (2026-11-21)

First release. Stateless contextual authentication for Laravel that tells apart the identity that signed in, the
principal it acts as and the session it signed in on.

### Features

* `Auth::identity()`, `Auth::principal()`, `Auth::tenant()` and `Auth::session()` through Laravel's own `Auth` facade, middleware and events
* a JWT guard whose access tokens carry RFC 9068 claims, signed with HMAC keys selected by key id
* a session for every sign-in, with idle and absolute lifetimes, and pending sessions that become active once their requirements are met
* refresh token rotation per application, with replay detection that revokes the session
* sign-in by password, one-time code, passkey, API key and OAuth client credentials with scopes
* a session service with one plain-value method per action, and request helpers that feed it
* per-guard policy, tenant authentication policies and switching the active tenant within a session
* password policy, password reset and identifier change flows
* rate limiting of sign-in, refresh, client credentials, password reset, identifier change and code requests
* session proofs and provenance: what a session proved, when, and the connection and client it came through
* seams for multi-factor and single sign-on packages: factor changes, freshness, external sign-in and re-authentication through a link, and assurance evidence
* revocation of sessions by identity, principal, tenant, link or factor
* lifecycle events with queue-safe snapshots, and an authentication context of plain values
* one storage setting for every table's connection, and per-request state isolated under Octane and queues
* a configuration check that other packages can extend, testing helpers and translatable messages
