# Look Ahead Gateway BFF

DLV-962's Local-only implementation forwards the exact managed test-account list,
allowance, create, reset and delete routes from the browser to Domain API using
the server-held bearer token. Mutations require the BFF CSRF token; internal
Identity operator routes remain private. It runs on the working Local stack
behind 4301 as of 2026-10-16; stable4300 remains separate.
The follow-up account-maintenance source also allowlists exact owner-bound
`POST /bff/api/v1/admin/accounts/{id}/downgrade` and `/delete` routes. Domain
authorizes both; BFF requires the session and CSRF token. DEV provider-owned
account deletion remains unavailable in Domain.

Java 21 / Spring Boot Backend for Frontend (BFF) for the Angular application.
It owns browser sessions, server-held
OAuth tokens and fixed routing to Identity and the Learning Domain API. It has no database
of its own and no private signing key; in DEV it reads one DynamoDB item, the DEV session status,
through `db/store/DevSessionStore`.

## Build and test one checkout

Install a Java 21 JDK, clone this repository, and run its pinned Gradle 9.6.1
Wrapper. No sibling checkout, private artifact registry or locally installed
project artifact is required. Dependencies come from Maven Central and the
Gradle Plugin Portal.

```sh
./.github/pipeline/build/fetch-contracts.sh
./gradlew --no-daemon clean test bootJar
```

The first command fetches the Domain API contract from the Content repository into
`build/contracts/` (see "Contracts with other repositories"); `DomainContractTest` reads it
there. Windows uses `gradlew.bat`. The executable is `build/libs/lookahead-gateway-<version>.jar`
(`lookahead-gateway-0.0.1-SNAPSHOT.jar` without `-PreleaseVersion`);
test reports are in `build/reports/tests/test/index.html`. The build retains Java
parameter names used by Spring MVC. Its Spring Boot BOM and plugin stay pinned
to the same version in `build.gradle`.

The application owns `ApiResponse` and `CsrfView`. These are small JSON transport
types, not a shared runtime JAR. Contract tests cover their serialization and
historical JSON inputs, byte-preserving Identity/Domain responses, error codes,
and credential filtering. Other services own their own transport types; changes
to an HTTP contract still require provider and consumer review.

The Wrapper checks the downloaded Gradle distribution against its published
SHA-256 checksum. CI additionally checks `gradle-wrapper.jar` against the
[official Gradle 9.6.1 checksum](https://downloads.gradle.org/distributions/gradle-9.6.1-wrapper.jar.sha256).
When upgrading Gradle, regenerate the Wrapper and update both reviewed checksums.

### Code style (DLV-1026)

Java follows Google Java Style as google-java-format 2.0.0 lays it out (2-space indent,
100 columns, its import order), applied by the Spotless Gradle plugin 8.11.0 (`build.gradle`).
`spotlessCheck` is part of `check`, so `./gradlew check` and CI fail on a mis-formatted file;
`./gradlew spotlessApply` formats. google-java-format leaves a line it cannot break (a long
name, a string without spaces), so `style/SourceLineLengthTest` fails on any Java line over 100
columns apart from package, import and URL lines, the exceptions of the guide.

The pipeline Python under `.github/pipeline/` follows PEP 8, formatted (Black-compatible, 88
columns) and linted (rules E, W, F, I) by Ruff 0.17.5 with `ruff.toml` at the repository root.
CI installs the hash-locked Ruff from `.github/pipeline/shared/requirements-style.txt` and runs
`ruff format --check .` and `ruff check .` from the root; locally `ruff format .` formats.

## Contracts with other repositories

No repository clones another at build or deploy time, and no repository keeps a copy of a
contract (owner decisions, 2026-11-05). Every cross-repository contract lives only in the
Content repository under `contracts/` (`registry.json` lists each one with its owner, master
path and consumers). A consumer fetches the master files it needs from Content `main` on its
own pull request, read-only, and runs its own tests against them. Contracts are public by
nature; anything that would need to stay private is not a contract but configuration, and it
belongs to Infra.

This Gateway owns `domain-api-v1` (`gateway-domain-contract/v1`: every Domain call this Gateway
makes, its method, path, success statuses and the response fields the Gateway reads). A change
to that contract is edited in Content first (`contracts/domain-api-v1.json`, its own Content
pull request), then this repository's pull request follows and is tested against the merged
master; Domain (`DomainProviderContractTest`) and Web (`check-gateway-contract.mjs`) adopt it after.

| Contract | Owner | Fetched to | Checked on this repo's PR by | What a failure means |
| --- | --- | --- | --- | --- |
| `domain-api-v1.json` (master: Content `contracts/domain-api-v1.json`) | this Gateway | `build/contracts/domain-api-v1.json` by `.github/pipeline/build/fetch-contracts.sh` (git-ignored, kept by `clean`) | `DomainContractTest`: the entries are well formed and unique, each proxied example is driven through `DomainProxyController.proxy` against a mock Domain and relays the listed status, the cloud sign-in actions match the call sites, every Domain path literal in `src/main/java` is listed, and the web paths are exactly the destinations the Gateway sends browsers to | The file is missing: the fetch step did not run, or could not (see below). A Gateway call is not in the contract, or a listed example is not relayed as listed: the master in Content is behind this Gateway's calls, or this pull request changed a call without editing the master first |

How the fetch works: `.github/pipeline/build/fetch-contracts.sh` reads the master through the GitHub contents
API (`Accept: application/vnd.github.raw+json`) and writes `build/contracts/`. In CI the step
"Fetch contracts from Content" runs it before the Gradle tests with the repository secret
`CONTENT_READ_TOKEN`, a fine-grained token whose only permission is Contents: read on the Content
repository; the token is never printed. Locally the script falls back to `GH_TOKEN`, then to your
own `gh auth login`:

```sh
./.github/pipeline/build/fetch-contracts.sh
./gradlew test --tests '*Contract*'
```

`CONTENT_REF` fetches another Content branch (for a contract change not yet merged) and
`CONTRACTS_DIR`, with `-PcontractsDir=<folder>` on Gradle (`-Dcontracts.dir` in the test JVM),
moves the folder. A missing file makes `DomainContractTest` fail with one message naming the
script to run. The fetch script failing names the file, the HTTP status and the fix: 401/403 is
an expired or under-scoped token, 404 is a file or branch that does not exist on Content (or a
token that cannot read the private repository). `docker build` also needs the fetched folder,
because the image build runs the tests. No workflow of this repository reads any other
repository, and the deploy and release workflows are unchanged.

## Standalone local smoke run

Tests use synthetic data and temporary loopback servers; they do not require a
database, Identity, Domain API or private curriculum. You can also start the BFF
alone to inspect its readiness, CSRF response and anonymous access denial:

```sh
SPRING_PROFILES_ACTIVE=local \
LOOKAHEAD_ENVIRONMENT=local \
LOOKAHEAD_OAUTH_ISSUER=http://127.0.0.1:14350 \
LOOKAHEAD_FRONTEND_ORIGIN=http://127.0.0.1:14350 \
APP_OAUTH_CLIENT_ID=lookahead-smoke \
LOOKAHEAD_GATEWAY_CLIENT_SECRET=synthetic-smoke-only-not-a-real-secret \
LOOKAHEAD_IDENTITY_UPSTREAM=http://127.0.0.1:14351 \
LOOKAHEAD_DOMAIN_UPSTREAM=http://127.0.0.1:14352 \
LOOKAHEAD_GATEWAY_COOKIE_NAME=LOOKAHEAD_SMOKE_GATEWAY \
LOOKAHEAD_IDENTITY_COOKIE_NAME=LOOKAHEAD_SMOKE_IDENTITY \
PORT=14350 java -jar build/libs/lookahead-gateway-0.0.1-SNAPSHOT.jar
```

Use a free loopback port; adjust the issuer and frontend origin together when
changing it. From a second terminal:

```sh
curl --fail http://127.0.0.1:14350/actuator/health/readiness
curl --fail http://127.0.0.1:14350/bff/api/v1/auth/csrf
curl --include http://127.0.0.1:14350/bff/api/v1/plans
```

Readiness returns `UP`, CSRF returns browser security-token metadata, and anonymous
plan access returns `401`. This checks the BFF process only. Login, curriculum and
saved plans require real Identity and Domain API instances with their databases
and matching environment configuration. The synthetic smoke credential is never
suitable for a deployed environment.

For a protected Author Delivery Plan visit, the browser keeps the exact
`/delivery-plan` destination through sign-in. Gateway accepts that path (and its
query or fragment) as an internal OAuth return destination, while rejecting
unrecognized `/delivery-plan/...` subpaths. The destination remains protected by
the Author capability check; this rule only preserves where a successful sign-in
returns.

## Container and CI

Build from this repository alone:

```sh
./.github/pipeline/build/fetch-contracts.sh
docker build --tag lookahead-gateway:local .
```

The Docker build runs all tests before packaging, so the fetched `build/contracts/` folder is
part of its context. The runtime image contains the
Java 21 JRE, `/opt/lookahead/app.jar` and the Java readiness helper in
`/opt/lookahead/health`. It runs as UID/GID `10001:10001`, listens on container
port `8080`, and checks `/actuator/health/readiness`. Its context allowlist
excludes repository history, local state, caches and private operational files.

GitHub Actions checks the Wrapper, runs the native Gradle tests and packaging,
then builds the image without pushing or deploying it. The workflow uses
read-only repository permissions and does not require AWS credentials. Infra
owns network, database and service orchestration; it consumes the built image.

## Runtime configuration

| Setting | Purpose |
| --- | --- |
| `LOOKAHEAD_ENVIRONMENT` | Explicit `local`, `dev` or `prod` |
| `SPRING_PROFILES_ACTIVE` | Matching environment profile; the entry point adds `gateway` |
| `LOOKAHEAD_OAUTH_ISSUER`, `LOOKAHEAD_FRONTEND_ORIGIN` | Same public browser origin |
| `APP_OAUTH_CLIENT_ID` | Dedicated client registered with Identity |
| `LOOKAHEAD_GATEWAY_CLIENT_SECRET` | Client secret shared only with Identity |
| `LOOKAHEAD_IDENTITY_UPSTREAM` | Fixed Identity origin |
| `LOOKAHEAD_DOMAIN_UPSTREAM` | Fixed Domain API origin; lower-cost DEV accepts exactly `https://domain.lookahead-dev.internal:8443` |
| `LOOKAHEAD_WEB_UPSTREAM` | Lower-cost DEV only: fixed Web origin for the static-shell proxy, exactly `https://web.lookahead-dev.internal:8443` |
| `LOOKAHEAD_DOMAIN_TRANSPORT` | `https` default, or explicit cloud-only `service-connect-tls` with exact `http://domain:8080` alias |
| `LOOKAHEAD_SECRETS_DIRECTORY` | Optional config-tree directory, defaults to `/run/secrets/` |
| `LOOKAHEAD_GATEWAY_COOKIE_NAME`, `LOOKAHEAD_IDENTITY_COOKIE_NAME` | Distinct environment-specific session-cookie names |
| `LOOKAHEAD_BIND_ADDRESS`, `PORT` | Defaults to loopback and `8080`; image binds inside its container |

Configuration-tree files can supply the named secret properties instead of
environment variables. Never commit real client secrets. DEV/PROD enforce HTTPS
origins and secure cookies, with only the explicit Service Connect Domain alias
exception described below; local mode permits fixed loopback/service HTTP
origins. Local host ports must bind to loopback. Cookie names must differ between
Gateway and Identity and between side-by-side deployments on the same hostname.

Optional local author previews use `APP_AUTHOR_PREVIEWS_ENABLED`,
`APP_AUTHOR_PREVIEWS_UPSTREAM` and the separate server-side shared key described
by `AuthorPreviewUpstream`. They stay disabled by default.

The repository remains
[lookahead-learning-gateway-bff](https://github.com/lookahead99ms/lookahead-learning-gateway-bff).
The `gateway` runtime role, Java entry point, configuration names and executable
name remain unchanged. Building a new image does not replace a running service.

## Logical sign-in controls

In Local, Identity owns durable sign-in admission and selective revocation. The Gateway exposes
[seven exact account/challenge routes](docs/sign-in-api.md), retains Identity CSRF,
and checks private BFF requests against the Identity-backed Domain account endpoint.
Verification outages fail closed; revoked sessions cannot use BFF CSRF or author
preview access just because a local OAuth principal remains in memory.

Set `LOOKAHEAD_SIGNIN_BINDING_COOKIE_NAME` and
`LOOKAHEAD_SIGNIN_CHALLENGE_COOKIE_NAME` consistently with Identity. Defaults are
`LOOKAHEAD_SIGNIN_BINDING` and `LOOKAHEAD_SIGNIN_CHALLENGE`. All three Identity cookie
names and the Gateway cookie name must differ; use deployment-specific names for
side-by-side LOCAL environments. These cookies remain server controlled and never
expose OAuth tokens to the frontend. No Google provider is activated by this work.
## Author preview review decisions

The authenticated BFF exposes three narrowly allowed Domain review routes for
listing governed artifacts, reading their event history and recording a decision.
See [Author review proxy](docs/author-review-api.md) for paths, request fields,
CSRF, idempotency and proxy limits. Domain independently requires the author
capability and records append-only review history. Recording a decision does not
edit delivery tickets, Git or GitHub. No new BFF configuration is required.


## Service deployment definition

This application deploys itself to DEV. Its deployment definition is
`.github/pipeline/deploy/dev/service.template.json` (the ECS task definition and service of the stack
`lookahead-dev-gateway`) with `.github/pipeline/deploy/dev/deploy-config.json` (cluster, stack, log group,
load-balancer target group, role and secret-version bindings, observation window), applied by
`.github/pipeline/deploy/deploy.py` through `04 · Deploy DEV`; `.github/pipeline/shared/README.md` describes the
stages. "Stable DEV upstreams" below has this service's own settings. Infra owns the shared AWS resources the service
runs on (network, cluster, IAM roles, secrets, registry). Since the owner decision of November 27, 2026 no tool or
workflow here reads a file of the Infra repository and Infra reads no file of this one; the earlier service contract
file in the root `deployment/` folder (`lookahead-service/v2`, the input of an offline planner Infra used to have)
was removed that day.


## DEV/PROD Cognito and Domain sign-in ownership

Set `LOOKAHEAD_ENVIRONMENT` explicitly to `dev` or `prod` to select Cognito. Local
continues using its existing Identity endpoints and cookie/CSRF contract. Cloud
requires `LOOKAHEAD_COGNITO_ISSUER`, `LOOKAHEAD_COGNITO_MANAGED_LOGIN`,
`LOOKAHEAD_COGNITO_SCOPE_PREFIX`, `APP_OAUTH_CLIENT_ID`, the ECS-injected
`LOOKAHEAD_GATEWAY_CLIENT_SECRET` and `LOOKAHEAD_DOMAIN_GATEWAY_SECRET`, plus fixed
HTTPS frontend and Domain origins by default. The selected AWS Service Connect
mode below constrains the Domain application hop to its exact proxy alias.
The issuer and managed-login hostname must
share the configured AWS region. Cloud does not create an Identity proxy.

The Gateway uses OIDC authorization code + PKCE, state and nonce, with fresh
managed authentication. Tokens, the Domain binding proof and replacement
challenge remain in the server session. Domain owns durable admission, the
cloud two-sign-in limit and revocation. Gateway owns browser sessions and CSRF.
Cloud account mutation routes use Gateway session-bound CSRF, including the
replacement challenge. Ordinary application requests cannot use a pending
challenge; loading the UI or CSRF does not destroy that challenge.

Successful replacement resumes through `/bff/login` only after Domain confirms
admission, preserving a safe return destination. Recent-auth confirmation uses
`/bff/login?reauthenticate=true&returnTo=%2Faccount`. Password-change acknowledgement
or current-sign-in revocation invalidates the Gateway session. Logout confirms
Domain revocation before clearing browser state; provider revoke uncertainty is
reported separately. The browser receives only a same-origin logout bridge,
which redirects to the configured Cognito logout endpoint.

No AWS SDK client or credentials are needed in Gateway or Angular: these are
OIDC/HTTP calls. Deployment, live Cognito connectivity and failover remain
unverified. Session loss requires a fresh login; this candidate does not claim
seamless Gateway failover. See [sign-in API modes](docs/sign-in-api.md).

### Private Domain transport

`LOOKAHEAD_DOMAIN_TRANSPORT` defaults to `https`; DEV/PROD then require a fixed
HTTPS `LOOKAHEAD_DOMAIN_UPSTREAM`. The selected AWS candidate instead sets
`LOOKAHEAD_DOMAIN_TRANSPORT=service-connect-tls` together with the exact
`LOOKAHEAD_DOMAIN_UPSTREAM=http://domain:8080`. This HTTP address is the ECS
Service Connect client alias: the application communicates with its local proxy,
and Service Connect owns TLS encryption between tasks. No other plaintext host,
port, path, user information, query or fragment is accepted. Local cannot select
this cloud mode and retains its existing service/loopback HTTP configuration.

Infra must enforce the proxy routing, TLS certificate/rotation lifecycle and
security groups that prevent direct plaintext task ingress. Gateway's setting
alone does not prove those controls are deployed. Cognito issuer, token, userinfo
and JWKS endpoints remain HTTPS with the standard JDK trust configuration. Domain
and provider HTTP clients retain bounded timeouts and do not follow redirects;
tokens, binding proofs and internal-service secrets remain server-side.

Tests run the browser security contract for both DEV and PROD with each supported
Domain transport and reject malformed proxy aliases. They verify the application
contract with controlled responses; actual Service Connect encryption, proxy
health, certificate rotation and blocked direct ingress require AWS evidence.

Run `./gradlew test bootJar` for the Local regressions and controlled-HTTP cloud
security tests. Fixtures cover CSRF, restricted challenges, replacement retry,
return destinations, password-session invalidation and logout failure behavior;
they do not contact AWS or certify a deployed environment.

## Environment tests and coverage

Run `./gradlew check bootJar` for the complete Gateway test suite, executable JAR,
JaCoCo HTML/XML reports and the minimum **85% production line coverage** gate.
The gate measures every production class without project-level exclusions.
Branch coverage is reported separately. Reports are generated under
`build/reports/jacoco/test/`; running filtered tests produces a partial report,
so use the complete `check` command for delivery evidence. The existing CI build
step also invokes `check` so its local workflow definition enforces this gate.

| Boundary | Automated coverage |
| --- | --- |
| Local | Actual Identity proxy/security filters, session/CSRF forwarding, account routes, safe redirects and environment YAML bindings |
| DEV | Actual Gateway security filters with controlled Domain/provider responses: admission, restricted challenge, CSRF, logout, password-session invalidation and safe continuation |
| PROD | The same cloud security contract under separate PROD origins, client, scopes and AWS region; confirms Local proxy/controller beans are absent |
| Environment wiring | Actual `application.yml` placeholders, provider URLs, redirect URI, secrets, secure cookies, HTTPS default, exact Service Connect alias and rejected cross-region/transport settings |
| ID token validation | Generated RSA signatures and loopback JWKS with configured DEV/PROD issuer/client validation; rejects wrong signature, issuer, audience and expired tokens |

Provider fixtures and generated keys are synthetic. These checks do not certify
live Cognito login/token exchange, external TLS certificates, private network
reachability, ECS secret delivery, deployed cookie/proxy behavior or multi-instance
recovery. Those remain deployment integration checks. The Gateway owns no
database; in DEV it only reads one DynamoDB item, the DEV session status, through `db/store/DevSessionStore`
(`DevSessionStoreTest` covers that read against a mocked SDK client). Store connectivity and readiness tests belong to
Domain (DynamoDB only since 2026-11-17).

The container readiness probe is production Java source at `src/main/java/com/lookahead/gateway/health/ContainerHealthcheck.java`, so the ordinary JaCoCo report includes it. Tests use loopback HTTP fixtures to cover healthy and failed responses, malformed bodies, redirects, unavailable endpoints, timeouts and interruption. The container probes `127.0.0.1:8080/actuator/health/readiness`, or `127.0.0.1:8081/actuator/health/readiness` when the task sets `LOOKAHEAD_RUNTIME_MODE=lower-cost-dev` (that profile moves actuator to the loopback management port), with a two-second connection limit and three-second request limit. The process-exit wrapper remains in the measured source inventory.

DLV-969 (2026-11-04), plain lines since 2026-11-17: why a task stopped serving is in the application's own log stream, as plain sentences (see "Logs: plain lines" below; nothing to filter on, search for the words). A failed probe writes one plain WARN line to the application's stdout (`/proc/1/fd/1`, falling back to the probe's stderr), in the same shape as the application's lines, with the reason code in the sentence (`CONNECTION_REFUSED`, `TIMEOUT`, `NOT_READY`, `HTTP_<status>`, `UNEXPECTED_ANSWER`, `NO_ANSWER`), the failures in a row and the seconds down: `2026-11-04T20:00:00.000Z WARN  Container health check failed: CONNECTION_REFUSED (nothing is listening on 127.0.0.1:8081); probe 127.0.0.1:8081/actuator/health/readiness, 1 failed in a row, down for 0 s`. Once when it starts or changes, then at most once a minute, and once at INFO when it passes again (`Container health check passed again: READY after 120 s down and 6 failed probes (last reason NOT_READY)`); `/tmp/lookahead-healthcheck.state` remembers between probes and never changes the exit code. Inside the application: every readiness and liveness change with its reason code in the sentence (`Readiness changed to REFUSING_TRAFFIC (was ACCEPTING_TRAFFIC): MARKED_REFUSING_TRAFFIC (…)`, `Liveness changed to BROKEN …: LIVENESS_BROKEN (…)`), one `Started and ready:` summary (version, release tag, commit, profiles, deployment environment, readiness, liveness, ports, upstream host names), any health indicator that is not UP (`Health check <name> is <status> (<reason>): …`, on change and once a minute; UP again once), every refused start naming the setting or injected variable by name only (`Startup refused: <setting> … (<reason>) …`), and one `Stopping: shutdown requested …` line with uptime and the readiness before the stop. Tests: `LifecycleLogTest`, `HealthLogTest`, `OpsLogTest`, `OAuthClientDetailsFactoryTest`, `DevServiceOriginsTest`, `ContainerHealthcheckTest`, `InjectedCredentialInitializerTest`, `InjectedCredentialValidatorTest`.

Docker resolves the checksum-pinned Gradle wrapper in a source-independent layer before copying build declarations and application sources. This reuses the wrapper download when source files change; dependency versions and the `clean test bootJar` build remain unchanged.

DEV/PROD client and Gateway-to-Domain secrets must contain the injected secret values. Startup rejects secret ARNs, unresolved configuration/CloudFormation references, whitespace/control characters and invalid lengths; ECS task-definition `valueFrom` resolves the ARN before application startup. Local configuration retains its existing contract.

## Logs: plain lines

Owner decision 2026-11-17: the Gateway's logs are for one person troubleshooting in CloudWatch, not for dashboards. Every
line is one sentence a person can read without a schema: no JSON, no key=value block, no logger name, thread, PID or service
name. The same pattern serves every profile (local, lower-cost-dev, prod); it is set once in `src/main/resources/application.yml`
(`logging.pattern.console`), so a local run reads exactly like DEV.

```
<UTC timestamp with millis> <LEVEL padded to 5> <sentence>  [request <first 8 characters of the request id>]
```

```
2026-11-17T20:41:18.144Z INFO  POST /bff/api/v1/auth/password/sign-in -> 200 in 371 ms  [request 5e17c0aa]
2026-11-17T20:41:18.110Z INFO  Upstream cognito InitiateAuth succeeded in 21 ms  [request 5e17c0aa]
2026-11-17T20:44:12.300Z WARN  Password sign-in refused: INVALID_CREDENTIALS (wrong email or password)  [request 7a51d9e0]
2026-11-17T21:05:41.120Z ERROR GET /bff/api/v1/admin/accounts failed after 3005 ms: upstream domain GET /api/v1/admin/accounts at domain.lookahead-dev.internal:8443 gave no answer in 3002 ms (SocketTimeoutException: Read timed out); answered 503 SERVICE_UNAVAILABLE; reference c71e0b58-…; the connection was made but no answer came in time: the domain is up but slow or stuck  [request c71e0b58]
java.net.SocketTimeoutException: Read timed out
	at …
2026-11-17T18:52:30.004Z INFO  Started and ready: Gateway 2026.11.17.1 (release v2026.11.17.18.00, commit abc1234), profiles [gateway,lower-cost-dev], environment dev, readiness ACCEPTING_TRAFFIC, liveness CORRECT, port 8443, management port 8081, upstreams domain=domain.lookahead-dev.internal:8443 web=web.lookahead-dev.internal:8443 cognito=us-east-2
```

The request bracket appears only on lines written while a browser request runs (the `requestId` MDC value `RequestLog`
sets); startup, health and shutdown lines end after the sentence. A stack trace follows the line only for ERROR lines.

**Levels.** INFO is normal progress. WARN is an expected refusal: wrong password, limit hit, CSRF, DEV gate, waiting
account, a 4xx answer from Domain or Cognito, an unreadable upstream answer. ERROR is something an operator must act on:
an upstream (Domain, Web, Identity, Cognito, DynamoDB) that gave no answer or answered 5xx, an AWS call refused with 403,
`AccessDeniedException`, `UnrecognizedClientException`, `InvalidSignatureException`, `ResourceNotFoundException` or
`ExpiredTokenException`, or a failure that escaped everything else (`UNEXPECTED_ERROR`). An AWS throttle
(`TooManyRequestsException`, `ThrottlingException`, 429) is a limit, so it stays INFO on the upstream line and WARN on the
`lookahead.limit` line. The word `ERROR` appears only as the level of ERROR lines; WARN and INFO sentences never contain it
(the tests forbid it), because the deploy's log scan treats it as a failed start.

**ERROR lines answer five questions in one sentence**: what was being done (the request method and path, or "Outside a
request"), which dependency and operation failed (service, operation, host or table/pool/app client), why (the exception
type and the dependency's own message, the HTTP status, the AWS error code and request id), what the browser got (status and
code), and where the stack trace is (`reference <request id>`, the same id the browser is told to quote). A hint closes the
line where the code knows the cause: a connect failure to Cognito or DynamoDB names the VPC endpoint and its security group;
one to Domain, Web or Identity names the task, its Cloud Map entry and its security group; a read timeout, an unresolved
host, a TLS handshake, missing task-role credentials, a denied permission and a missing table or pool each have their own.
The line is written once, at the end of the request, by `RequestLog`, which is where the answer is known; it replaces that
request's summary line. A request that swallowed the failure and still answered reads `GET /x -> 200 in 50 ms, but upstream
… gave no answer …; the request was answered without it`. When Domain answered 5xx and its body (relayed to the browser)
carried a `reference`, the Gateway line carries that same reference, so one CloudWatch search finds Domain's ERROR line and
the Gateway's.

**What is quoted.** On ERROR lines the dependency's exception message is quoted (the deepest cause with a message, since
Spring's and the SDK's wrappers repeat the URL): IAM denials name the role and the action, SDK messages name the endpoint.
`OpsLog.safe` first makes it one line of at most 400 characters and masks query strings, `Bearer`/`Basic` credentials,
`Authorization`/`Cookie`/`X-LookAhead-*` header values, `password=`/`secret=`/`token=`/`session=`-shaped values and email
addresses. WARN and INFO lines never quote a message: exception types and stable codes only. Request bodies, headers, cookies
and query strings are never read for the log.

**Searching in CloudWatch** (Log Insights or the console filter box, both are substring searches):

| To find | Search for |
| --- | --- |
| Everything one request did | `[request 5e17c0aa]` (the first 8 characters of the `X-Request-Id` the browser received) |
| What went wrong | `ERROR` (then the `reference` on that line, which equals the full request id) |
| A refusal and why | the code: `INVALID_CREDENTIALS`, `REQUEST_REJECTED`, `DEV_ADMISSION_REQUIRED`, `TOO_MANY_REQUESTS` |
| One route | its path: `/bff/api/v1/auth/password/sign-in` |
| Upstream health | `Upstream domain`, `Upstream cognito`, `gave no answer`, `answered 503` |
| Why a task stopped serving | `Readiness changed`, `Health check`, `Container health check`, `Startup refused`, `Stopping:` |
| A Domain failure from the Gateway side | the Domain `reference` id, present on both services' lines |

The structured keys (`event.action`, `reason`, `upstream.service`, …) are still attached to every event and asserted by the
tests (`LogCapture.pairs`), so a log pipeline could render them again, but the console pattern does not print them: every
sentence names its own code and actor. The deploy's log scan (`.github/pipeline/deploy/dev/deploy-config.json` `logFailurePatterns`:
`ERROR`, `startup denied`, `AccessDeniedException`, `Unable to create tempDir`) keeps working: the level word is the first
word after the timestamp, `AccessDeniedException` is quoted on the ERROR line of a denied AWS call, and the two fixed phrases
are unchanged. Tests: `LifecycleLogTest` (the real pattern renders exact lines), `RequestLogTest` and `OpsLogTest` (ERROR
sentences, masking, the request bracket and the stack trace), `ContainerHealthcheckTest` (the probe's plain line).

## SAST gate diagnostics

`python3 .github/pipeline/build/check.py sarif` requires completed CodeQL invocations,
valid rule/result inventories and exercised, source-bound exceptions. A failure
prints a reviewed constant reason (for example, missing invocation inventory or
unexercised exception) while leaving untrusted error text and SARIF messages out
of public logs. Warning/error notifications still block; this diagnostic change
does not waive findings or weaken the security gate. Raw SARIF and source
databases remain unpublished. Run the tooling regressions with
`python3 -m unittest discover -s .github/pipeline/build -p 'test_checks.py'`.

SAST exception hashes are also checked in the first tooling-test step; review
the security boundary before updating a hash after a source change. Expiry and
mandatory exception usage stay enforced. SARIF trace notifications (`none`)
are informational alongside `note`; warnings, errors and unknown levels block.
A rejected notification logs only its level and a bounded Java diagnostic ID,
never its message, source snippet, locations or properties.


The November 17 base refresh includes Ubuntu's `apt` and `libapt-pkg6.0t64`
`2.8.4ubuntu0.1` fix for CVE-2026-109518 and removes its expired vulnerability
exception. Both base images and the built image are scanned without vulnerability
ignores; see [security CI](docs/security-ci.md).

The Docker builder uses digest-pinned Eclipse Temurin Java 21 Ubuntu 24.04
(`21-jdk-noble`); the runtime uses a separately pinned Java 21 Ubuntu 24.04 image
(`21-jre-noble`). The runtime uses glibc and Ubuntu's account-creation
commands, retains numeric user/group 10001 and the existing Java health probe,
and needs no added curl or application SDK. Distroless Java 21 Debian candidates
were investigated but rejected because their complete package scans still found
blocking vulnerabilities. No image exception is used.

The scanner blocks High, Critical and Unknown severities, including unfixed
findings, and requires complete OS/Java package coverage for built images.
A passing base scan does not certify the application: CI scans both exact pinned
bases and the final image. Local Docker smoke checks are separate from AWS
activation, network, IAM and cloud profile verification.



The request's reauthenticate parameter can force fresh OAuth; it cannot grant
access. Reusing a sign-in needs an authenticated server session, its stored
client and successful Domain verification. `GatewayBffApplicationCloudIntegrationTest`
covers missing clients, anonymous callers, rejected Domain verification and
forced reauthentication; existing CSRF and restricted-session regressions remain
active. Earlier October 9 PR analysis omitted the bypass finding, but main analysis
reported it again. The completed full scan still reports the fresh-OAuth branch
after the control-flow clarification. Its reviewed false-positive disposition is
bound to the exact current file SHA and rule, expires October 19, 2026, and is
owned by DLV-918. Request-parameter variants cannot grant access. Full-scan
configuration below remains required; changed-source, unused, expired or
unreviewed dispositions continue to block. New hosted proof remains required.

On October 9, 2026, the pinned AMD64 candidates passed complete base/final
package scans and the isolated three-application Local authentication contract
with fresh synthetic PostgreSQL databases. All applications ran as 10001:10001
with a read-only root filesystem, capped temporary storage and healthy Java
readiness probes. That proof did not certify Cognito connectivity in AWS; its PostgreSQL
databases have since been retired (DLV-970, 2026-11-17: the Domain stores in DynamoDB only).

When a SAST exception is not exercised, the gate writes and prints bounded finding
metadata and `unusedSastExceptions` before failing. Review the exact rule/file
against the completed scan before retiring an exception; absence is not automatic
approval. Missing analysis, warnings, expired or changed-source exceptions and
unreviewed findings still block. SARIF messages and source snippets are not printed.

PR and main SAST gates require full repository analysis. Diff-informed and
overlay analysis are explicitly disabled in the pinned action; incremental SARIF
is rejected. An alert disappearing from changed-lines-only analysis is not proof
that its exception is obsolete. New authentication control flow always terminates
fresh OAuth before reuse, and Domain compares missing credentials unconditionally
before denying authentication. Hosted full-scan proof remains required.

The `release.yml` workflow (`01 · Full`; it replaced the earlier `release-image.yml`) reuses the full CI job, then
exports its exact scanned image as a one-day archive. Publication loads that
archive without rebuilding, validates source/Dockerfile/workflow/archive/config
digests, and uses a separately reviewed DEV OIDC role. Its only source selector is
the calendar release tag its `release` job cuts at the run commit: that job resolves the tag to its commit once,
requires that commit to be on `main`, freezes the record (`release-source` artifact),
CI builds that commit while the workflow and `.github/pipeline/` run from `main`, the
frozen record is the expected source for the environment check, and the tag is
re-checked before credentials. Rollback is a new tag at an older `main` commit; the
scanned and registry receipts record the built commit and the executed workflow commit
separately. It requires an immutable DEV ECR repository and the `dev`
environment restricted to `main`; the owner approves each publication in an issue
(see `.github/pipeline/shared/README.md`). Registry
receipt verifies remote manifest/config identity. Private content and AWS credentials
are never bundled in the image.

Publication explicitly pushes only the verified `linux/amd64` manifest (Docker API
1.46 or newer). The registry receipt checks its config digest against the saved
archive; Docker Desktop index IDs are kept separate from that config identity.

## Platform reviews relay (DLV-928)

The proxy allows only the exact `/bff/api/v1/platform-reviews` routes (canonical lowercase
UUIDs) and accepts `PUT` for these routes and the delivery plan (below) only; other routes keep
GET/POST/DELETE. Writes reject query strings. Upload bodies are relayed unparsed and bounded to 21 MiB
(`spring.servlet.multipart.enabled=false`, so the Gateway never parses multipart); Domain
enforces the image rules. `SignInReturnDestination.safeReturn` now accepts `/admin` paths, so
sign-in returns to admin pages directly. Tests: `DomainProxyRoutesTest`, `DomainProxyControllerTest`,
`SignInReturnDestinationTest`.

## Delivery plan relay (DLV-971)

`DomainProxyRoutes.deliveryRoute` forwards the delivery plan the same way as platform reviews,
with the session's bearer token and the session-bound CSRF token on writes; `If-Match` travels
unchanged. The exact routes, `/bff/api/v1/...` to Domain `/api/v1/...`:

| Method | Route | Note |
| --- | --- | --- |
| GET | `/delivery/plan` | query string allowed |
| POST | `/delivery/plan/work-items` | |
| PUT | `/delivery/plan/work-items/{id}` | `id` is `[A-Za-z0-9][A-Za-z0-9._-]{0,79}` |
| POST | `/delivery/plan/work-items/{id}/resolve-conflict` | |
| PUT | `/delivery/plan/inbox` | the Delivery Plan page's Upload plan file: the local plan JSON as the body, merged by the Domain at once (owner or co-author; Domain decides); 8 MB body limit |
| POST | `/delivery/plan/inbox/sync` | Sync plan inbox: merges a file already placed in `delivery/inbox/` (owner or co-author) |
| POST | `/platform-reviews/{uuid}/promote` | part of `platformReviewRoute`; puts a review on the plan |
| POST | `/sweeps/run` | `sweepsRoute`; the owner's job buttons (Close idle tickets on Support tickets and feedback, Clean up admissions on People & Access) (`{"job": "support-requests" \| "delivery-inbox" \| "admissions" \| "all"}`; Domain answers the owner alone, 403 for an admin, 400 for another job, 409 `SWEEP_NOT_AVAILABLE` for `admissions` on a local Domain); 16 KB body limit |

DELETE on the plan or a work item, PUT on the plan itself and malformed ids are not routes
(404 or 405, never forwarded). Sessions: a signed-in staff sign-in forwards; signed out answers
401 as every `/bff/api/v1` route; a DEV test session (`TestSessionState.active`) is refused
for all six routes with the Previews/Architecture refusal (HTTP 401, empty body, Domain not
asked), because test accounts are learners and never edit the plan or run its jobs. The other
platform-review routes keep forwarding for a test session. Domain decides staff permissions. The
routes are listed in the Domain contract (`domain-api-v1.json` in Content). Tests:
`DomainProxyRoutesTest`, `DomainProxyControllerTest`, `TestSessionControllerIntegrationTest`.

## Blaze catalog route (DLV-931)

The catalog route is now `/blaze`. `SignInReturnDestination.safeReturn` accepts `/blaze` and
`/blaze/...` as sign-in return destinations and keeps `/look-ahead/...` for old bookmarks and
open tabs; the web app owns any redirect from the old route. `/content/**` is relayed
unchanged, so `/content/blaze/...` needs no Gateway change. Test: `SignInReturnDestinationTest`.

## Account theme and profile links (DLV-932)

In Local mode the Identity proxy also relays `POST /api/v1/account/preferences`
(theme) and `POST /api/v1/account/links` (GitHub, LinkedIn, X and website links)
exactly like `POST /api/v1/account/profile`: they are in the Identity proxy
security chain, so Identity checks its own session and CSRF token; only the
Identity cookies, `Content-Type`, `Accept` and `X-CSRF-TOKEN` are forwarded;
bodies are capped at 8 KiB; Identity 4xx responses are kept and 5xx responses
become a sanitized 503. Other methods are rejected. Identity owns validation
and the response shape (see the Identity README). Cloud mode (`dev`/`prod`) does
not serve these two routes yet. Tests: `AccountIdentityControllerTest`,
`AccountIdentityProxyTest`, `IdentityProxyControllerIntegrationTest`.


## Staff access and cloud account preferences (DLV-930/933)

The exact `/bff/api/v1/admin/access` GET/POST, `/catalog` GET, `/lookup` POST and
`/bff/api/v1/account/permissions` GET paths proxy to Domain with server-held
tokens; role checks remain Domain-owned. Writes require Gateway CSRF and bounded
request bodies. Identity's internal account directory is never publicly proxied.
In DEV/PROD, `/api/v1/account/preferences` and `/api/v1/account/links` now select
AccountCloudController and Domain persistence, retaining Local request shapes.
Cloud services remain unprovisioned; no live AWS verification is claimed.

### Lower-cost DEV candidate

The `lower-cost-dev` profile adds Gateway-owned DEV admission and public TLS,
internal mTLS to Web/Domain, process-local admission/learner sessions and the
`/dev/session`, `/dev/csrf`, `/dev/leave` workflow. Admission lasts at most8 hours;
learner inactivity expires after30 minutes. Status polling does not keep learner
sessions alive. Leave DEV attempts learner sign-out, clears both local states even
if the upstream is unavailable, then chains both fixed provider logout redirects.
A failed remote operation is not reported as confirmed revocation.

ECS injects immutable-version secret fields. Private keys must be one complete
unencrypted PKCS8 PEM block with line-separated boundaries; incomplete envelopes,
extra blocks and surrounding material are rejected before startup. `InjectedCredentialInitializer` validates
certificate validity, remaining lifetime, SAN, EKU, chain, matching PKCS8 keys,
Gateway's exact client subject and distinct public/internal keys before context
refresh, then installs scalar properties and inline Spring PEM bundles. Public
provider trust and internal client identity remain separate; no TLS files or
Secrets Manager application client are required. Injected names are
`LOOKAHEAD_TLS_{SCHEMA,SERVER_CERTIFICATE,SERVER_KEY,CLIENT_CERTIFICATE,CLIENT_KEY,TRUST}`,
`APP_OAUTH_CLIENT_ID`, `LOOKAHEAD_GATEWAY_CLIENT_SECRET` and
`LOOKAHEAD_DOMAIN_GATEWAY_SECRET`; `LOOKAHEAD_TLS_SERVER_NAME` is public configuration.
The Gateway BFF reads no `LOOKAHEAD_ADMISSION_*` variable (since November 26, 2026 the start no longer
asks for the admission client ID and secret).
A validation failure reports only a fixed diagnostic and denies startup. This profile
is DEV-only and is not a replacement for the ordinary local configuration.
It is locally implemented, not deployed. Infra owns the candidate templates,
the finite runtime jobs and the DEV session runbook.
Provider login, negative AWS reachability and complete cutover tests remain pending.

### Stable DEV upstreams (DLV-968 S3, November 1, 2026)

One service per application: the lower-cost DEV profile reaches Domain and Web by
their stable private DNS names, configured explicitly by the task definition as
`LOOKAHEAD_DOMAIN_UPSTREAM=https://domain.lookahead-dev.internal:8443` and
`LOOKAHEAD_WEB_UPSTREAM=https://web.lookahead-dev.internal:8443`. Startup validation
(`DevServiceOrigins`) accepts exactly these two values: any other host, port, scheme
or path denies startup, and the Web value is never accepted as the Domain upstream
or vice versa. The internal client certificate is sent only to these two hosts over
HTTPS 8443; public OAuth connections use the public trust context, and the TLS
hostname check verifies each upstream leaf against the injected internal trust.
`LOOKAHEAD_RELEASE_SLOT` is no longer read. Transition only: the retired
`domain-blue|green` / `web-blue|green` names stay accepted until S5 removes the slot
services (dated comment in `DevServiceOrigins`). The earlier blue/green slot model is
described in Infra's own documentation.

Deployment (DLV-968 decision V, November 1, 2026): `.github/pipeline/deploy/dev/service.template.json` and
`.github/pipeline/deploy/dev/deploy-config.json` describe one ECS service `lookahead-dev-gateway` (task definition family
of the same name) on the stack `lookahead-dev-gateway`; `04 · Deploy DEV` (`.github/pipeline/deploy/deploy.py`, see
`.github/pipeline/shared/README.md`) renders one change set per run and ECS performs a rolling update with
circuit-breaker rollback; `desired_count` 1 serves, 0 parks the service. The single service registers in
the existing NLB target group `lookahead-dev-gateway-blue` (`TargetGroupArn` in the deploy configuration):
the ingress listener stays on its blue target group, and the unused green group is removed together with
the ingress stack in phase 3. The container start grace is 180 s with five health-check retries (Spring
Boot needs 75-90 s on 512 CPU units; a 60 s grace killed healthy tasks on November 1, 2026).

### DEV activation preparation (DLV-914, October 30, 2026)

The DEV task definition Infra generated for this application at the time (replaced on November 1, 2026 by this
repository's own `.github/pipeline/deploy/dev/service.template.json`) runs the image with
`SPRING_PROFILES_ACTIVE=lower-cost-dev`, `LOOKAHEAD_ENVIRONMENT=dev`, `LOOKAHEAD_RUNTIME_MODE=lower-cost-dev`,
`LOOKAHEAD_DOMAIN_TRANSPORT=application-mtls`, `LOOKAHEAD_RELEASE_SLOT=blue|green` and
`LOOKAHEAD_DOMAIN_UPSTREAM=https://domain-<slot>.lookahead-dev.internal:8443` (both replaced on November 1, 2026
by the stable upstreams above), the public hostname as
`LOOKAHEAD_TLS_SERVER_NAME` and `LOOKAHEAD_FRONTEND_ORIGIN=https://<hostname>`, the application pool issuer,
managed-login origin and scope prefix, the admission pool ID and managed-login origin (no longer read since DLV-969; this repository's task template stopped setting them on November 26, 2026), the operations table
name in `LOOKAHEAD_DEV_STATE_TABLE`, `AWS_REGION`, and `JAVA_TOOL_OPTIONS` pointing at
`/opt/lookahead/dns.security`. ECS injects the nine credential fields listed above from immutable secret
versions (eleven until the two admission fields left on November 26, 2026); `APP_OAUTH_CLIENT_ID` arrives as an
injected JSON field, not a plain environment value. The container listens on TLS 8443 only (plaintext on that port is refused with
400), serves actuator health/info on loopback HTTP 8081, and the ECS health command runs
`com.lookahead.gateway.health.ContainerHealthcheck`, which probes 8081 in this mode. The NLB target group
checks TCP 8443; no HTTP health path is exposed publicly.

`GatewayBffApplicationLowerCostDevIntegrationTest` boots the real application with exactly these names and synthetic
injected certificates and secrets: it proves the `spring.factories` initializer runs, TLS serves the injected
certificate, readiness answers on the management port, every protected route (including `/actuator/info`,
`/bff/logout/complete`) is gated by admission, `/dev/access`, `/bff/login` and the learner OAuth start pass
the gate unadmitted and run against the learner client with PKCE and `prompt=login` (DLV-969: the gate opens
on a Look Ahead pool sign-in; no separate admission client remains), and a
missing injected field denies startup with the fixed diagnostic. It makes no AWS call; it is not proof of
Cognito, DynamoDB, Service discovery, IAM or NLB behavior. `OAuthClientDetailsFactoryTest` and `UpstreamHttpConfigurationTest` pin the bindings
Domain's `docs/dev-activation.md` expects: the slot-specific Domain DNS name on application mTLS 8443 only
(Domain's loopback 8081 readiness port, the other slot, plaintext and bare hostnames are refused before any
connection), the exact application issuer, client ID and the four scopes Domain's token verifier requires,
and one shared DomainGateway secret binding.

Runtime AWS calls and their IAM needs (task role `lookahead-dev-app-task`): `dynamodb:GetItem` on the
operations table limited to partition key `dev`. The `cognito-idp:AdminGetUser` call on the tester pool left
with DLV-969 (November 2, 2026): the DEV gate now opens on the Look Ahead pool sign-in itself. The Gateway BFF
no longer reads any `LOOKAHEAD_ADMISSION_*` variable: the pool ID and managed-login origin went unread with DLV-969,
and since November 26, 2026 the start no longer reads, validates or requires the client ID and client secret and
publishes no `app.admission.*` property; the task template no longer injects any of the four. An account
Domain has not admitted yet lands on `/?access=pending` with the gate admission kept.
The Gateway never writes the table and never reads Secrets Manager itself; secret delivery and image pulls
are execution-role concerns. `/dev/session` reports `deadline`, `warning` and whether an `operation` guard
is held; it does not invent a lifecycle phase, and an unreachable table answers 503.

October 30 fix: before or after admission expiry, `GET /dev/session` (and any other non-bypassed `/dev/`
path) now answers the JSON `401 DEV_ADMISSION_REQUIRED` / `503 DEV_ADMISSION_UNAVAILABLE` contract instead
of a login-page redirect, matching the other API prefixes; the Web shell polls it as an API. Tests:
`DevAccessFilterTest`, `ContainerHealthcheckTest`, `GatewayBffApplicationLowerCostDevIntegrationTest`.

The retained `lookahead-service/v2` service contract for Infra's older Service Connect planner and the release pipeline's
optional `DEV_VERIFY_URL` check were removed on November 27, 2026: nothing read either. A deploy is proven by
the verification and observation of `04 · Deploy DEV` itself (`.github/pipeline/shared/README.md`).
Exact resource bindings, IAM requirements and findings of this preparation are recorded in the private Content handoff
`src/delivery-plan/evidence/DLV-914-gateway-activation-preparation-20261030/`.

Lower-cost DEV security events use the dedicated `lookahead.security.audit` logger
with fixed outcome names and random event IDs. The filter preserves HTTP responses
and emits no request paths, tokens or bodies. Infra owns the separately scoped
audit relay and90-day archive; local tests do not verify AWS delivery.

The Docker context explicitly includes only `.github/pipeline/build/container/dns.security`
from the pipeline folder (`.dockerignore` names that one file, not its folders). Keep this exact
allowance when changing the runtime COPY; credential/private-file exclusions remain in effect.


DLV-930 invitation activation: `GET /api/v1/auth/me` does not claim staff access.
Managed sign-in restoration first reads the account, then submits the bodyless
`POST /bff/api/v1/auth/invitations/activate` with the session CSRF token, and loads
current grants/plans from the returned account. Gateway forwards only POST without
query parameters to Domain `/api/v1/auth/invitations/activate` using its server-held
bearer. Domain requires account scope and uses only provider-verified principal
email. No eligible invitation is a no-op; retries/concurrent claims append one
claim event. Conflicting existing assignments return 409. The flow does not change
the sign-in return URL or enable first-time cloud admission. Local signup still
cannot prove mailbox ownership. Deploy Domain and Gateway before the updated Web
client; do not use the old mutating GET as fallback if POST fails.

## Membership routing (DLV-209)

Public GET `/bff/api/v1/membership/plans` and `/bff/api/v1/sales/active` forward to Domain. Account access-records, purchase lookup and POST purchase/quote routes require the BFF session; every write also requires its session-bound CSRF token. Forward `Idempotency-Key` unchanged on purchases/staff upgrades. Domain enforces account ownership and staff permissions. Saved study-plan routes are unchanged. Exact `/pricing` is an allowed login return destination. Local payments are simulated; no Stripe calls originate here. Run `./gradlew test` for route and session-CSRF checks.


DLV-961 source adds authenticated, read-only forwarding for
`/bff/api/v1/account/access-summary` and
`/bff/api/v1/admin/accounts/{id}/access-summary`. Domain derives the labels and
checks owner/admin/co-author authority; the Gateway keeps its existing session
boundary and exact UUID route allowlist. No test-account maintenance credentials
or internal seed endpoints are forwarded. Runtime activation remains pending.

## People account directory

`GET /bff/api/v1/admin/accounts?query=&page=0` relays the owner directory with the Gateway session and server-held Domain bearer. Only GET is allowlisted; private Identity enumeration is not proxied. Domain enforces owner authorization; browser cookies and Authorization headers are never relayed.

### Workflow run identification and approval context

Actions run titles (owner decision 2026-11-27, DLV-1025) are the short workflow
name followed by what the run is about, joined by ` · `: `04 · Deploy DEV ·
v2026.11.27.19.00` (a park adds ` · 0 tasks`), `05 · Recover DEV ·
v2026.11.27.19.00`, `06 · Restart DEV · gateway-bff`. Titles never carry the branch,
the event or the run number; GitHub shows the number itself. `01 · Full`,
`02 · Build`, `03 · Publish` and CI have no `run-name`, so GitHub shows its
default: the commit message on a merge push, the pull request title on a pull
request, the workflow name on a dispatch. `.github/pipeline/shared/test_workflow.py`
(`RunTitleTests`) pins every title. Existing run history is unchanged. Approval issues, where produced, show exact source commit links
and associated PRs merged into main. Push-triggered approvals include the
verified push range when available; manual/pinned sources are explicitly scoped
to their exact revision, not claimed as a delta since the previous deployment.
The central Content/Infra approval flows retain this snapshot with the approval
receipt and disclose lookup failures or bounded/truncated results. Runtime APIs,
workflow triggers and AWS grants are unchanged. Approval issue titles and the comment to post are
readable since DLV-1027 (`DEV: Deploy gateway-bff v…`, `APPROVE deploy dev gateway-bff v…`); the table is in
[readable approvals](.github/pipeline/shared/README.md#readable-approvals-dlv-1027).


The Gateway's two source-bound SAST exceptions were re-reviewed on October 21,
2026 and expire after October 28. See [security CI](docs/security-ci.md) for scope
and verification requirements. Expiry, source changes and unmatched findings
continue to block CI; renewal is never automatic.

### Calendar image releases

DEV image releases use one shared `lookahead-dev-ecr` repository and `gateway-bff-vyyyy.mm.dd.hh.<00-nn>` tags. The source Git tag omits `gateway-bff-`. UTC counters start at `00` each hour independently per app. Run `python3 .github/pipeline/shared/release_version.py next --app gateway-bff` to suggest the next version from remote Git tags; this does not create or reserve a tag. `01 · Full` cuts the next tag itself at its run commit (`pipeline_tag.py cut`); nobody types or pushes a tag. CI verifies the tag/source before building and retains app/version/source/config/archive/manifest provenance. Deployment still selects an immutable digest. Prefixes organize images; IAM upload scope covers the shared repository.
Gradle builds accept `-PreleaseVersion=yyyy.mm.dd.hh.NN`; local builds retain the snapshot default.


DEV image publication uses the existing shared deployment role with an
`image-publish-*` session name required by its trust policy. The role explicitly
restricts these sessions to ECR publication operations; the workflow retains its
additional repository-scoped session policy, existing approval and scan gates.
Infra owns the reviewed policy update and registry provisioning. These local
workflow changes do not install IAM policies or publish an image.
