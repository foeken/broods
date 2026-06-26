# Security Review: broods

## Scope

Deep repository scan of the checked-out `beeblastco/broods` Git revision.

- Scan mode: deep_repository
- Target kind: git_revision
- Target ID: target_sha256_1de8c26ccd1d0f3d05df14f3a98004fb6369b1d6c4e4cb55ed951ecc1b2b654d
- Revision: bb20f2389df0e115b6087cd76d2bac095c991498
- Inventory strategy: repository
- Included paths: .
- Excluded paths: none
- Runtime or test status: No full production Convex, AWS, Kubernetes, EventBridge, WorkOS, Loki/Tempo, gateway, or model-provider environment was available; validation used static source/control/sink tracing and bounded local probes where feasible.
- Artifacts reviewed: artifacts/02_discovery/rank_input.jsonl, artifacts/02_discovery/deep_review_input.jsonl, artifacts/deep_merge/canonical_candidate_inventory.md, artifacts/05_findings/validation_summary.md, artifacts/05_findings/attack_path_analysis_report.md
- Scan context: Discovery saturated after a completed no-new-cluster round. Every canonical candidate received discovery, validation, and attack-path receipts.

Limitations and exclusions:
- Several findings retain deployment-specific proof gaps that require live service validation to refine severity.
- The scan did not modify repository files.

### Scan Summary

| Field | Value |
| --- | --- |
| Reportable findings | 28 |
| Severity mix | high: 9, medium: 11, low: 8 |
| Confidence mix | high: 5, medium: 22, low: 1 |
| Coverage | complete |
| Validation mode | Deep discovery saturation followed by centralized validation and attack-path analysis. |

Canonical artifacts: `scan-manifest.json`, `findings.json`, and `coverage.json`. This report is a deterministic projection of those files.

## Threat Model

Broods is a multi-tenant agent platform with dashboard/Convex control-plane APIs, runtime/deployment keys, CLI deploy flows, agent execution sandboxes, uploaded tools, GitHub skill imports, webhooks, cron schedules, and observability backends.

### Assets

- Tenant secrets such as environment variables, runtime API keys, provider keys, webhook secrets, deploy keys, CLI tokens, and service tokens.
- Control-plane integrity for projects, environments, agents, skills, tools, deployments, cron jobs, and observability.
- Sandbox/workspace filesystem, network, Kubernetes, and provider isolation boundaries.

### Trust Boundaries

- Member versus owner/admin authorization for plaintext secrets and production controls.
- Project/environment-scoped runtime or deploy keys versus account-wide resources.
- Tenant-controlled URLs, archives, prompts, and tool code versus infrastructure egress and sandbox execution.
- Service-token forwarding versus caller-selected account and resource names.

### Attacker Capabilities

- Authenticated org/project member.
- Holder of a scoped deployment key, CLI token, endpoint runtime key, or leaked environment runtime key.
- Tenant who can configure agents, webhooks, model provider settings, custom tools, skills, or cron resources.
- Public runtime caller when an agent is intentionally exposed.

### Security Objectives

- Preserve tenant, project, environment, and account boundaries.
- Keep plaintext secrets and runtime credentials role-gated and out of logs/URLs.
- Ensure runtime/deploy keys cannot mutate or observe broader account resources than intended.
- Enforce sandbox and outbound network boundaries in provider-level controls.

### Assumptions

- Authenticated members and scoped-key holders are lower-trust than admins/owners for secrets and account-wide controls.
- Missing live production setup lowers confidence but is not counterevidence when repository code establishes source/control/sink reachability.

## Findings

| Finding | Severity | Confidence |
| --- | --- | --- |
| [Deployment runtime keys can manage cron jobs and schedule private agent runs](#finding-1) | high | high |
| [Org members can reveal the environment runtime API key](#finding-2) | high | high |
| [Long-lived CLI login tokens are not revalidated against current org admin membership](#finding-3) | high | medium |
| [Scoped deploy keys can replace account-wide skill bundles through service-token sync](#finding-4) | high | medium |
| [Org members can reveal plaintext environment variables](#finding-5) | high | high |
| [Project creator authId bypass ignores current org membership and role](#finding-6) | high | high |
| [Scoped deploy keys can update or prune account-wide custom tools through service-token sync](#finding-7) | high | medium |
| [Scoped deploy-key cron sync can update account-wide cron jobs by name](#finding-8) | high | medium |
| [Scoped deploy and CLI tokens can reveal environment secrets and runtime keys](#finding-9) | high | medium |
| [Environment creation and production initialization allow member-level cloning and promotion](#finding-10) | medium | medium |
| [Endpoint runtime keys can read observability for every endpoint in the same environment](#finding-11) | medium | medium |
| [Canvas and CLI sandbox config writes bypass Kubernetes option validation](#finding-12) | medium | medium |
| [CLI browser bridge redirects freshly minted login codes to any localhost callback](#finding-13) | medium | medium |
| [Environment runtime keys can invoke public agents outside their project or environment scope](#finding-14) | medium | high |
| [GitHub skill imports extract archives before enforcing bundle size limits](#finding-15) | medium | medium |
| [Org members can create, overwrite, or delete environment variables used by agents and sandboxes](#finding-16) | medium | medium |
| [Runtime API keys are placed in WebSocket URL query strings](#finding-17) | medium | medium |
| [Kubernetes S3-mounted workspace sandboxes run agent-controlled code in privileged root pods](#finding-18) | medium | medium |
| [Shared service token can act on arbitrary X-Account-Id scopes](#finding-19) | medium | medium |
| [Project members can manage outbound agent webhooks and read webhook signing secrets](#finding-20) | medium | medium |
| [Runtime-key direct API conversation namespaces are caller-controlled without caller binding](#finding-21) | low | medium |
| [Custom environment names are interpolated into Loki and Tempo backfill queries](#finding-22) | low | low |
| [Workspace bash confinement can be bypassed through runtime path construction](#finding-23) | low | medium |
| [Environment runtime keys can poll async status results for other account agents](#finding-24) | low | medium |
| [Workspace-backed bash restriction can be bypassed through heredoc body stripping](#finding-25) | low | medium |
| [Model provider baseURL validation may allow DNS-to-private SSRF through AI SDK clients](#finding-26) | low | medium |
| [Restricted Kubernetes sandbox network policy allows DNS egress to any destination](#finding-27) | low | medium |
| [Lifecycle webhook URL validation may allow DNS-rebinding SSRF to private targets](#finding-28) | low | medium |

### Confidence Scale

| Label | Meaning |
| --- | --- |
| high | Direct evidence supports the finding with no material unresolved blocker. |
| medium | Evidence supports a plausible issue, but material runtime or reachability proof remains. |
| low | Evidence is incomplete and the item is retained only for explicit follow-up. |

<a id="finding-1"></a>

### [1] Deployment runtime keys can manage cron jobs and schedule private agent runs

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | high |
| Confidence rationale | Confidence is based on static source/control/sink validation with existing test evidence; runtime reproduction not attempted because cron effects require configured AWS EventBridge/Lambda/storage services with proof gaps: No live EventBridge schedule was created with a deployment key.; Final business intent for allowing deployment keys on cron self-routes is not documented as an explicit security policy exception.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | apps/core/functions/account-manage/handler.ts:154-160, apps/core/functions/account-manage/handler.ts:800-806, apps/core/functions/account-manage/handler.ts:445-452, apps/core/functions/account-manage/handler.ts:472-478, apps/core/functions/account-manage/handler.ts:431-437, apps/core/functions/harness-processing/handler.ts:1212-1237, apps/core/functions/harness-processing/handler.ts:1185-1196, apps/core/functions/_shared/storage/agent-config.ts:54-58, apps/core/functions/_shared/auth.ts:16-28, apps/core/functions/_shared/auth.ts:60-72, apps/core/functions/account-manage/handler.ts:154-159, apps/core/functions/account-manage/handler.ts:800-817, apps/core/functions/account-manage/handler.ts:790-798, apps/core/functions/account-manage/handler.ts:421-491, apps/gateway/src/index.ts:1034-1044, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/account-manage/handler.ts:146-150, apps/core/functions/account-manage/handler.ts:154-161, apps/core/functions/account-manage/handler.ts:421-491, apps/core/functions/account-manage/handler.ts:800-806, apps/core/functions/account-manage/handler.ts:154-160, apps/core/functions/account-manage/handler.ts:421-491, apps/core/functions/account-manage/handler.ts:445-453, apps/core/functions/account-manage/handler.ts:466-488, apps/core/functions/account-manage/handler.ts:787-797, apps/core/functions/account-manage/handler.ts:800-806, packages/convex/cliHttp.ts:48-51, packages/convex/cliHttp.ts:226-230, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/account-manage/handler.ts:154-160, apps/core/functions/account-manage/handler.ts:800-809, apps/core/functions/account-manage/handler.ts:445-488, apps/core/functions/_shared/storage/cron.ts:110-160, packages/convex/cliHttp.ts:48-51, packages/convex/cliHttp.ts:141-143, apps/core/functions/account-manage/handler.ts:431-443, apps/core/functions/account-manage/handler.ts:462-464, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/account-manage/handler.ts:154-159, apps/core/functions/account-manage/handler.ts:440-488, apps/core/functions/_shared/storage/dynamo/cron.ts:236-300, apps/core/functions/_shared/storage/dynamo/cron.ts:302-390, apps/core/functions/_shared/auth.ts:20-22, apps/core/functions/account-manage/handler.ts:154-159, apps/core/functions/account-manage/handler.ts:432-457, apps/core/functions/account-manage/handler.ts:787-797, apps/core/functions/account-manage/cron.ts:35-78, apps/core/functions/harness-processing/handler.ts:1185-1196, apps/core/functions/harness-processing/integrations.ts:413-423, apps/core/functions/_shared/auth.ts:60-72, apps/core/functions/account-manage/handler.ts:154-161, apps/core/functions/account-manage/handler.ts:800-818, apps/core/functions/account-manage/handler.ts:421-491, apps/core/functions/account-manage/handler.ts:787-797, apps/core/functions/account-manage/cron.ts:35-47, apps/core/functions/_shared/storage/cron.ts:110-125, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/account-manage/handler.ts:154-161, apps/core/functions/account-manage/handler.ts:440-459, apps/core/functions/account-manage/handler.ts:462-491, apps/docs/docs/operations.md:148-164, apps/docs/docs/api-reference/openapi.yaml:1587-1593, apps/core/functions/account-manage/handler.ts:154-159, apps/core/functions/account-manage/handler.ts:440-488, packages/convex/cliHttp.ts:226-230 |

#### Summary

Deployment runtime keys can manage cron jobs and schedule private agent runs. A party holding an environment runtime key that was intended for public runtime calls can mutate account cron state, trigger arbitrary scheduled prompts/events, execute private agents, and inspect cron run history. This may expose tool outputs, model responses, approvals, or side effects from agents that were not publicly accessible.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets A project/environment deployment runtime key is accepted as AuthContext.kind=deployment after bearer-token lookup. reach GET, POST, PATCH, DELETE, and run-list operations on account cron jobs through handleCronRoute. because requireAccountAuth blocks deployment credentials by default, but allowDeployment=true on the cron route bypasses that default. assertCronAgentExists only checks account-wide agent existence and active status..

**Root Control** — `apps/core/functions/account-manage/handler.ts:154-159`

This `root_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:800-809`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function requireAccountAuth(
    auth: AuthContext,
    options: { allowServiceToken?: boolean; allowDeployment?: boolean } = {},
): Extract<AuthContext, { kind: "account" }>["account"] {
    if (auth.kind === "deployment" && options.allowDeployment === true) {
        return auth.account;
    }
    if (auth.kind === "deployment") {
        throw new AccountEndpointUnauthorizedError();
    }
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:790-798`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    }
    const agent = await getStorage().agents.getById(accountId, agentId);
    if (!agent) {
        throw new Error("Cron job agentId must reference an existing agent");
    }
    if (agent.status !== "active") {
        throw new Error("Cron job agentId must reference an active agent");
    }
}
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation with existing test evidence; runtime reproduction not attempted because cron effects require configured AWS EventBridge/Lambda/storage services

**Root Control** — `apps/core/functions/account-manage/handler.ts:154-159`

This `root_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:800-809`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function requireAccountAuth(
    auth: AuthContext,
    options: { allowServiceToken?: boolean; allowDeployment?: boolean } = {},
): Extract<AuthContext, { kind: "account" }>["account"] {
    if (auth.kind === "deployment" && options.allowDeployment === true) {
        return auth.account;
    }
    if (auth.kind === "deployment") {
        throw new AccountEndpointUnauthorizedError();
    }
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:790-798`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    }
    const agent = await getStorage().agents.getById(accountId, agentId);
    if (!agent) {
        throw new Error("Cron job agentId must reference an existing agent");
    }
    if (agent.status !== "active") {
        throw new Error("Cron job agentId must reference an active agent");
    }
}
```

#### Dataflow

A project/environment deployment runtime key is accepted as AuthContext.kind=deployment after bearer-token lookup. -\> requireAccountAuth blocks deployment credentials by default, but allowDeployment=true on the cron route bypasses that default. assertCronAgentExists only checks account-wide agent existence and active status. -\> GET, POST, PATCH, DELETE, and run-list operations on account cron jobs through handleCronRoute.

- **Source:** A project/environment deployment runtime key is accepted as AuthContext.kind=deployment after bearer-token lookup.

- **Sink:** GET, POST, PATCH, DELETE, and run-list operations on account cron jobs through handleCronRoute.

- **Outcome:** A party holding an environment runtime key that was intended for public runtime calls can mutate account cron state, trigger arbitrary scheduled prompts/events, execute private agents, and inspect cron run history. This may expose tool outputs, model responses, approvals, or side effects from agents that were not publicly accessible.

**Root Control** — `apps/core/functions/account-manage/handler.ts:154-159`

This `root_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:800-809`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function requireAccountAuth(
    auth: AuthContext,
    options: { allowServiceToken?: boolean; allowDeployment?: boolean } = {},
): Extract<AuthContext, { kind: "account" }>["account"] {
    if (auth.kind === "deployment" && options.allowDeployment === true) {
        return auth.account;
    }
    if (auth.kind === "deployment") {
        throw new AccountEndpointUnauthorizedError();
    }
```

**Closest Control** — `apps/core/functions/account-manage/handler.ts:790-798`

This `closest_control` location supports `BROODS-DS-006` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    }
    const agent = await getStorage().agents.getById(accountId, agentId);
    if (!agent) {
        throw new Error("Cron job agentId must reference an existing agent");
    }
    if (agent.status !== "active") {
        throw new Error("Cron job agentId must reference an active agent");
    }
}
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A project/environment deployment runtime key is accepted as AuthContext.kind=deployment after bearer-token lookup.

- **Outcome:** A party holding an environment runtime key that was intended for public runtime calls can mutate account cron state, trigger arbitrary scheduled prompts/events, execute private agents, and inspect cron run history. This may expose tool outputs, model responses, approvals, or side effects from agents that were not publicly accessible.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A party holding an environment runtime key that was intended for public runtime calls can mutate account cron state, trigger arbitrary scheduled prompts/events, execute private agents, and inspect cron run history. This may expose tool outputs, model responses, approvals, or side effects from agents that were not publicly accessible.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-2"></a>

### [2] Org members can reveal the environment runtime API key

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | high |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No runtime gateway call was executed with a recovered key because that would require service setup.; Exact downstream blast radius depends on enabled publicAccess and observability deployment configuration.. |
| Category | Authorization bypass / secret exposure |
| CWE | CWE-862, CWE-200 |
| Affected lines | packages/convex/AGENTS.md:11, apps/docs/docs/operations.md:150-164, packages/convex/model/ownership/org.ts:16-18, packages/convex/model/ownership/project.ts:9-21, packages/convex/model/ownership/environment.ts:9-20, packages/convex/agentDeployments.ts:260-283, packages/convex/agentDeployments.ts:67-80, packages/convex/agentDeployments.ts:297-354, apps/dashboard/app/(main)/\[projectId\]/dashboard/page.tsx:78-87, apps/dashboard/app/components/NodeSidePanel.tsx:273-286, apps/core/functions/harness-processing/integrations.ts:389-418, apps/gateway/src/index.ts:117-146, packages/convex/AGENTS.md:11, packages/convex/agentDeployments.ts:259-268, packages/convex/agentDeployments.ts:269-273, packages/convex/model/ownership/environment.ts:17-20, packages/convex/model/ownership/project.ts:17-38, packages/convex/agentDeployments.ts:296-340, packages/convex/agentDeployments.ts:66-80, packages/convex/agentDeployments.ts:275-283, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/harness-processing/integrations.ts:403-444, apps/dashboard/app/components/NodeSidePanel.tsx:273-288, apps/dashboard/app/components/side-panel/DetailsTab.tsx:533-569, packages/convex/agentDeployments.ts:259-285, packages/convex/agentDeployments.ts:269-283, packages/convex/agentDeployments.ts:296-306, packages/convex/model/ownership/project.ts:9-38, apps/core/functions/_shared/auth.ts:60-71, packages/convex/AGENTS.md:11, packages/convex/README.md:30-32, packages/convex/agentDeployments.ts:259-285, packages/convex/agentDeployments.ts:296-348, packages/convex/model/ownership/environment.ts:9-20, packages/convex/model/ownership/project.ts:9-15, apps/core/functions/_shared/auth.ts:60-72, apps/core/functions/harness-processing/integrations.ts:384-444, apps/gateway/src/index.ts:116-155, packages/convex/agentDeployments.ts:259-283, packages/convex/model/ownership/environment.ts:9-20, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/org.ts:10-18, packages/convex/agentDeployments.ts:296-360, packages/convex/model/ownership/org.ts:8-18, packages/convex/agentDeployments.ts:297-360, packages/convex/agentDeployments.ts:259-284, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/environment.ts:9-20, packages/convex/agentDeployments.ts:300-347, apps/core/functions/_shared/auth.ts:60-72, apps/core/functions/harness-processing/integrations.ts:380-430 |

#### Summary

Org members can reveal the environment runtime API key. Disclosure of the environment runtime key lets a member authenticate to the public runtime/gateway surfaces for that environment. It can be used for observability WebSocket access and for public direct-agent endpoints when publicAccess is enabled; it also exposes a long-lived secret the docs say owners can recover without rotating.

#### Root Cause

The violated invariant is that `Authorization bypass / secret exposure` controls must be enforced at the server-side boundary. The implementation lets Public Convex query agentDeployments.revealKeyForEnvironment, reached by dashboard monitoring/tracing and the node side panel. reach decryptApiKey decrypts the stored fp_agent runtime key and revealKeyForEnvironment returns it to the caller. because The query is documented as Owner-only but gates with getOwnedEnvironment, which accepts any org member via getOwnedProject without a required role..

**Root Control** — `packages/convex/agentDeployments.ts:269-273`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/agentDeployments.ts:259-268`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Owner-only: decrypts the environment's stored runtime key so the dashboard can
 * stream logs/traces without re-minting. Returns null when the environment has no
 * deployment yet. Reactive by design, so a freshly generated key appears without
 * a reload.
 */
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Root Control** — `packages/convex/agentDeployments.ts:269-273`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/agentDeployments.ts:259-268`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Owner-only: decrypts the environment's stored runtime key so the dashboard can
 * stream logs/traces without re-minting. Returns null when the environment has no
 * deployment yet. Reactive by design, so a freshly generated key appears without
 * a reload.
 */
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
```

#### Dataflow

Public Convex query agentDeployments.revealKeyForEnvironment, reached by dashboard monitoring/tracing and the node side panel. -\> The query is documented as Owner-only but gates with getOwnedEnvironment, which accepts any org member via getOwnedProject without a required role. -\> decryptApiKey decrypts the stored fp_agent runtime key and revealKeyForEnvironment returns it to the caller.

- **Source:** Public Convex query agentDeployments.revealKeyForEnvironment, reached by dashboard monitoring/tracing and the node side panel.

- **Sink:** decryptApiKey decrypts the stored fp_agent runtime key and revealKeyForEnvironment returns it to the caller.

- **Outcome:** Disclosure of the environment runtime key lets a member authenticate to the public runtime/gateway surfaces for that environment. It can be used for observability WebSocket access and for public direct-agent endpoints when publicAccess is enabled; it also exposes a long-lived secret the docs say owners can recover without rotating.

**Root Control** — `packages/convex/agentDeployments.ts:269-273`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/agentDeployments.ts:259-268`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-003` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Owner-only: decrypts the environment's stored runtime key so the dashboard can
 * stream logs/traces without re-minting. Returns null when the environment has no
 * deployment yet. Reactive by design, so a freshly generated key appears without
 * a reload.
 */
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Public Convex query agentDeployments.revealKeyForEnvironment, reached by dashboard monitoring/tracing and the node side panel.

- **Outcome:** Disclosure of the environment runtime key lets a member authenticate to the public runtime/gateway surfaces for that environment. It can be used for observability WebSocket access and for public direct-agent endpoints when publicAccess is enabled; it also exposes a long-lived secret the docs say owners can recover without rotating.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. Disclosure of the environment runtime key lets a member authenticate to the public runtime/gateway surfaces for that environment. It can be used for observability WebSocket access and for public direct-agent endpoints when publicAccess is enabled; it also exposes a long-lived secret the docs say owners can recover without rotating.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-3"></a>

### [3] Long-lived CLI login tokens are not revalidated against current org admin membership

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live token minted before demotion was exercised.; Operational revocation outside this repository, if any, was not visible in source.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/cliAuth.ts:60-78, packages/convex/cliAuth.ts:145-156, packages/convex/cliAuth.ts:317-337, packages/convex/cliHttp.ts:52-66, packages/convex/cliSync.ts:103-140, packages/convex/cliHttp.ts:88-172, packages/convex/cliSync.ts:235-268, packages/convex/cliSync.ts:544-580, packages/convex/orgMembers.ts:145-230 |

#### Summary

Long-lived CLI login tokens are not revalidated against current org admin membership. A demoted or removed admin can continue using a 90-day CLI token to deploy/change resources, reveal environment variables, recover runtime API keys, and manage project/environment resources across the org account.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets Former org admin with an unexpired fp_cli token minted while authorized. reach CLI HTTP routes for manifest sync, runtime-key retrieval, environment variable reveal/set/remove, and external resource sync. because CLI tokens are minted only after an admin membership check, but later token resolution verifies only token status/expiry and account status. It does not re-check that the token authId is still a member/admin of the token org before converting the token to the org account secret hash..

**Root Control** — `packages/convex/cliAuth.ts:317-326`

This `root_control` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function resolveActiveCliToken(ctx: MutationCtx, tokenHash: string) {
    const token = await ctx.db
        .query("cliTokens")
        .withIndex("by_tokenHash", (q) => q.eq("tokenHash", tokenHash))
        .unique();
    const now = Date.now();
    if (!token || token.status !== "active" || (token.expiresAt !== undefined && token.expiresAt < now)) {
        return null;
    }

```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliSync.ts:235-244`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const ensureRuntimeKeyBySecretHash = internalMutation({
    args: {
        secretHash: v.string(),
        project: v.string(),
        environment: v.string(),
        rotate: v.optional(v.boolean()),
        auditSync: v.optional(v.object({
            resourceCount: v.number(),
            prune: v.boolean(),
        })),
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Root Control** — `packages/convex/cliAuth.ts:317-326`

This `root_control` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function resolveActiveCliToken(ctx: MutationCtx, tokenHash: string) {
    const token = await ctx.db
        .query("cliTokens")
        .withIndex("by_tokenHash", (q) => q.eq("tokenHash", tokenHash))
        .unique();
    const now = Date.now();
    if (!token || token.status !== "active" || (token.expiresAt !== undefined && token.expiresAt < now)) {
        return null;
    }

```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliSync.ts:235-244`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const ensureRuntimeKeyBySecretHash = internalMutation({
    args: {
        secretHash: v.string(),
        project: v.string(),
        environment: v.string(),
        rotate: v.optional(v.boolean()),
        auditSync: v.optional(v.object({
            resourceCount: v.number(),
            prune: v.boolean(),
        })),
```

#### Dataflow

Former org admin with an unexpired fp_cli token minted while authorized. -\> CLI tokens are minted only after an admin membership check, but later token resolution verifies only token status/expiry and account status. It does not re-check that the token authId is still a member/admin of the token org before converting the token to the org account secret hash. -\> CLI HTTP routes for manifest sync, runtime-key retrieval, environment variable reveal/set/remove, and external resource sync.

- **Source:** Former org admin with an unexpired fp_cli token minted while authorized.

- **Sink:** CLI HTTP routes for manifest sync, runtime-key retrieval, environment variable reveal/set/remove, and external resource sync.

- **Outcome:** A demoted or removed admin can continue using a 90-day CLI token to deploy/change resources, reveal environment variables, recover runtime API keys, and manage project/environment resources across the org account.

**Root Control** — `packages/convex/cliAuth.ts:317-326`

This `root_control` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function resolveActiveCliToken(ctx: MutationCtx, tokenHash: string) {
    const token = await ctx.db
        .query("cliTokens")
        .withIndex("by_tokenHash", (q) => q.eq("tokenHash", tokenHash))
        .unique();
    const now = Date.now();
    if (!token || token.status !== "active" || (token.expiresAt !== undefined && token.expiresAt < now)) {
        return null;
    }

```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliSync.ts:235-244`

This `sink` location supports `BROODS-DS-025` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const ensureRuntimeKeyBySecretHash = internalMutation({
    args: {
        secretHash: v.string(),
        project: v.string(),
        environment: v.string(),
        rotate: v.optional(v.boolean()),
        auditSync: v.optional(v.object({
            resourceCount: v.number(),
            prune: v.boolean(),
        })),
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Former org admin with an unexpired fp_cli token minted while authorized.

- **Outcome:** A demoted or removed admin can continue using a 90-day CLI token to deploy/change resources, reveal environment variables, recover runtime API keys, and manage project/environment resources across the org account.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A demoted or removed admin can continue using a 90-day CLI token to deploy/change resources, reveal environment variables, recover runtime API keys, and manage project/environment resources across the org account.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-4"></a>

### [4] Scoped deploy keys can replace account-wide skill bundles through service-token sync

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live Convex/account-manage/S3 reproduction was attempted because the required service setup and secrets were unavailable.; Practical impact requires another same-account environment or agent to reference the same account skill path or name.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/deployKeys.ts:1-5, packages/convex/cliSync.ts:110-149, packages/convex/cliHttp.ts:48-70, packages/convex/cliHttp.ts:109-143, packages/convex/cliHttp.ts:453-472, packages/convex/cliHttp.ts:726-745, apps/core/functions/account-manage/handler.ts:145-151, apps/core/functions/account-manage/skills.ts:42-58, apps/core/functions/harness-processing/skills.ts:98-127, packages/convex/cliSync.ts:110-150, packages/convex/cliHttp.ts:42-70, packages/convex/cliHttp.ts:109-143, packages/convex/cliHttp.ts:437-525, packages/convex/cliHttp.ts:726-746, apps/core/functions/account-manage/handler.ts:164-171, apps/core/functions/account-manage/handler.ts:638-675, apps/core/functions/account-manage/handler.ts:718-752, apps/core/functions/harness-processing/tools/index.ts:201-228, apps/core/functions/harness-processing/tools/custom-tool-executor.ts:320-340 |

#### Summary

Scoped deploy keys can replace account-wide skill bundles through service-token sync. A deploy key scoped to one project/environment can overwrite account-level skill content identified by skill name. Any other agent or environment that references the same account skill path can later load attacker-controlled instructions or resources.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets A deploy key is intended to authorize only one project/environment and resolveCliAuth enforces that boundary at the Convex CLI route. reach PUT /accounts/me/skills/{name} replaces the S3 prefix for an account-wide skill bundle. because manifestMatchesRoute and resolveCliAuth bind the request path to the deploy key, but accountManageFetchWithServiceToken forwards only X-Account-Id plus BROODS_SERVICE_AUTH_SECRET..

**Root Control** — `packages/convex/cliHttp.ts:48-57`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        // Resolve the token to an account secret hash, enforcing deploy-key scope
        // against the route's project/environment. `scoped` keys can't forward to
        // broods's cron API (which only knows the org secret), so cron sync
        // is skipped for them — `forwardToken` is null in that case.
        const resolved = await ctx.runQuery(internal.cliSync.resolveCliAuth, {
            tokenHash: auth.secretHash,
            project: route.project,
            environment: route.environment,
        });
        const cliResolved = resolved ? null : await ctx.runMutation(internal.cliAuth.resolveCliToken, {
```

**Root Control** — `packages/convex/cliHttp.ts:109-118`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "manifest" && req.method === "PUT") {
            const body = await req.json() as { manifest?: unknown; prune?: boolean; rotateRuntimeKey?: boolean };
            const manifest = body.manifest;
            if (!manifest || typeof manifest !== "object") {
                return json({ error: "Request body must include manifest" }, 400);
            }
            if (!manifestMatchesRoute(manifest, route)) {
                return json({ error: "Manifest project/environment must match the request path" }, 400);
            }
            const originalManifest = manifest as CliManifest;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Root Control** — `packages/convex/cliHttp.ts:48-57`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        // Resolve the token to an account secret hash, enforcing deploy-key scope
        // against the route's project/environment. `scoped` keys can't forward to
        // broods's cron API (which only knows the org secret), so cron sync
        // is skipped for them — `forwardToken` is null in that case.
        const resolved = await ctx.runQuery(internal.cliSync.resolveCliAuth, {
            tokenHash: auth.secretHash,
            project: route.project,
            environment: route.environment,
        });
        const cliResolved = resolved ? null : await ctx.runMutation(internal.cliAuth.resolveCliToken, {
```

**Root Control** — `packages/convex/cliHttp.ts:109-118`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "manifest" && req.method === "PUT") {
            const body = await req.json() as { manifest?: unknown; prune?: boolean; rotateRuntimeKey?: boolean };
            const manifest = body.manifest;
            if (!manifest || typeof manifest !== "object") {
                return json({ error: "Request body must include manifest" }, 400);
            }
            if (!manifestMatchesRoute(manifest, route)) {
                return json({ error: "Manifest project/environment must match the request path" }, 400);
            }
            const originalManifest = manifest as CliManifest;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

#### Dataflow

A deploy key is intended to authorize only one project/environment and resolveCliAuth enforces that boundary at the Convex CLI route. -\> manifestMatchesRoute and resolveCliAuth bind the request path to the deploy key, but accountManageFetchWithServiceToken forwards only X-Account-Id plus BROODS_SERVICE_AUTH_SECRET. -\> PUT /accounts/me/skills/{name} replaces the S3 prefix for an account-wide skill bundle.

- **Source:** A deploy key is intended to authorize only one project/environment and resolveCliAuth enforces that boundary at the Convex CLI route.

- **Sink:** PUT /accounts/me/skills/{name} replaces the S3 prefix for an account-wide skill bundle.

- **Outcome:** A deploy key scoped to one project/environment can overwrite account-level skill content identified by skill name. Any other agent or environment that references the same account skill path can later load attacker-controlled instructions or resources.

**Root Control** — `packages/convex/cliHttp.ts:48-57`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        // Resolve the token to an account secret hash, enforcing deploy-key scope
        // against the route's project/environment. `scoped` keys can't forward to
        // broods's cron API (which only knows the org secret), so cron sync
        // is skipped for them — `forwardToken` is null in that case.
        const resolved = await ctx.runQuery(internal.cliSync.resolveCliAuth, {
            tokenHash: auth.secretHash,
            project: route.project,
            environment: route.environment,
        });
        const cliResolved = resolved ? null : await ctx.runMutation(internal.cliAuth.resolveCliToken, {
```

**Root Control** — `packages/convex/cliHttp.ts:109-118`

This `root_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "manifest" && req.method === "PUT") {
            const body = await req.json() as { manifest?: unknown; prune?: boolean; rotateRuntimeKey?: boolean };
            const manifest = body.manifest;
            if (!manifest || typeof manifest !== "object") {
                return json({ error: "Request body must include manifest" }, 400);
            }
            if (!manifestMatchesRoute(manifest, route)) {
                return json({ error: "Manifest project/environment must match the request path" }, 400);
            }
            const originalManifest = manifest as CliManifest;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-014` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A deploy key is intended to authorize only one project/environment and resolveCliAuth enforces that boundary at the Convex CLI route.

- **Outcome:** A deploy key scoped to one project/environment can overwrite account-level skill content identified by skill name. Any other agent or environment that references the same account skill path can later load attacker-controlled instructions or resources.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A deploy key scoped to one project/environment can overwrite account-level skill content identified by skill name. Any other agent or environment that references the same account skill path can later load attacker-controlled instructions or resources.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-5"></a>

### [5] Org members can reveal plaintext environment variables

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | high |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live Convex tenant was exercised; runtime reproduction would require Convex auth/database setup.; The static trace does not prove how easily a member enumerates variable ids, though the mutation itself accepts ids and member-readable settings paths exist.. |
| Category | Authorization bypass / secret exposure |
| CWE | CWE-862, CWE-200 |
| Affected lines | packages/convex/AGENTS.md:11, packages/convex/README.md:24-30, packages/convex/model/ownership/org.ts:16-18, packages/convex/model/ownership/project.ts:9-21, packages/convex/model/ownership/environment.ts:9-20, packages/convex/environmentVariables.ts:193-234, apps/dashboard/app/(main)/\[projectId\]/settings/components/EnvironmentsPanel.tsx:40, packages/convex/AGENTS.md:11, packages/convex/environmentVariables.ts:187-200, packages/convex/environmentVariables.ts:207-209, packages/convex/model/ownership/environment.ts:17-20, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/org.ts:8-17, packages/convex/environmentVariables.ts:217-234, packages/convex/environmentVariables.ts:187-235, packages/convex/environmentVariables.ts:207-210, packages/convex/model/ownership/environment.ts:9-20, packages/convex/model/ownership/project.ts:9-38, packages/convex/AGENTS.md:11, packages/convex/README.md:25-32, packages/convex/environmentVariables.ts:193-235, packages/convex/model/ownership/environment.ts:9-20, packages/convex/model/ownership/project.ts:9-15, packages/convex/model/ownership/org.ts:8-18, packages/convex/environmentVariables.ts:1-4, packages/convex/environmentVariables.ts:86-124, packages/convex/environmentVariables.ts:187-235, packages/convex/environmentVariables.ts:238-254, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/environment.ts:9-20, packages/convex/environmentVariables.ts:187-207, packages/convex/environmentVariables.ts:35-50, packages/convex/environmentVariables.ts:212-235, packages/convex/schema.ts:335-354, packages/convex/environmentVariables.ts:193-234, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/environment.ts:9-20, packages/convex/environmentVariables.ts:21-45, packages/convex/project.ts:292-334 |

#### Summary

Org members can reveal plaintext environment variables. Disclosure of tenant environment variables, which commonly include BYO model keys, provider credentials, webhook secrets, or sandbox/tool/channel credentials. The project documentation states environment-variable plaintext reveal is owner-only, so an ordinary member crossing that boundary is a direct tenant-secret exposure.

#### Root Cause

The violated invariant is that `Authorization bypass / secret exposure` controls must be enforced at the server-side boundary. The implementation lets Public Convex mutation environmentVariables.reveal, reachable from the dashboard eye-control or directly by a member who knows/obtains projectId, environmentId, and variableId from member-readable project data. reach decryptAgentConfigBlob decrypts the environment variable blob and the mutation returns { value } to the caller after writing an audit row. because environmentVariables.reveal calls getOwnedEnvironment; getOwnedEnvironment calls getOwnedProject; getOwnedProject does not require owner/admin and orgRoleMeets allows any membership when requiredRole is omitted..

**Root Control** — `packages/convex/environmentVariables.ts:207-209`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/environmentVariables.ts:193-202`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Root Control** — `packages/convex/environmentVariables.ts:207-209`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/environmentVariables.ts:193-202`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

#### Dataflow

Public Convex mutation environmentVariables.reveal, reachable from the dashboard eye-control or directly by a member who knows/obtains projectId, environmentId, and variableId from member-readable project data. -\> environmentVariables.reveal calls getOwnedEnvironment; getOwnedEnvironment calls getOwnedProject; getOwnedProject does not require owner/admin and orgRoleMeets allows any membership when requiredRole is omitted. -\> decryptAgentConfigBlob decrypts the environment variable blob and the mutation returns { value } to the caller after writing an audit row.

- **Source:** Public Convex mutation environmentVariables.reveal, reachable from the dashboard eye-control or directly by a member who knows/obtains projectId, environmentId, and variableId from member-readable project data.

- **Sink:** decryptAgentConfigBlob decrypts the environment variable blob and the mutation returns { value } to the caller after writing an audit row.

- **Outcome:** Disclosure of tenant environment variables, which commonly include BYO model keys, provider credentials, webhook secrets, or sandbox/tool/channel credentials. The project documentation states environment-variable plaintext reveal is owner-only, so an ordinary member crossing that boundary is a direct tenant-secret exposure.

**Root Control** — `packages/convex/environmentVariables.ts:207-209`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/model/ownership/project.ts:9-15`

This `root_control` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function getOwnedProject(
    ctx: QueryCtx | MutationCtx,
    authId: string,
    projectId: Id<"projects">,
) {
    return getProjectForRole(ctx, authId, projectId);
}
```

**Weak Reveal Control And Sink** — `packages/convex/environmentVariables.ts:193-202`

This `weak_reveal_control_and_sink` location supports `BROODS-DS-001` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Public Convex mutation environmentVariables.reveal, reachable from the dashboard eye-control or directly by a member who knows/obtains projectId, environmentId, and variableId from member-readable project data.

- **Outcome:** Disclosure of tenant environment variables, which commonly include BYO model keys, provider credentials, webhook secrets, or sandbox/tool/channel credentials. The project documentation states environment-variable plaintext reveal is owner-only, so an ordinary member crossing that boundary is a direct tenant-secret exposure.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. Disclosure of tenant environment variables, which commonly include BYO model keys, provider credentials, webhook secrets, or sandbox/tool/channel credentials. The project documentation states environment-variable plaintext reveal is owner-only, so an ordinary member crossing that boundary is a direct tenant-secret exposure.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-6"></a>

### [6] Project creator authId bypass ignores current org membership and role

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | high |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live demotion/removal scenario was executed in Convex.; Some individual downstream functions may add their own extra checks, so each sink still needs its local guard considered; representative high-impact sinks do not add a current-membership check.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/model/ownership/project.ts:23-36, packages/convex/project.ts:140-147, packages/convex/project.ts:267-276, packages/convex/project.ts:291-335, packages/convex/orgMembers.ts:145-230, packages/convex/environmentVariables.ts:193-235, packages/convex/agentDeployments.ts:265-284, packages/convex/agentDeployments.ts:297-360, packages/convex/deployKeys.ts:76-155 |

#### Summary

Project creator authId bypass ignores current org membership and role. A removed or demoted non-owner project creator can retain project access, including updating/deleting projects, revealing environment variables, revealing/rotating runtime API keys, creating deploy keys, and accessing workspace/tool resources tied to the project.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets WorkOS-authenticated Convex dashboard/API caller who originally created an org project. reach Dashboard mutations/queries that reveal or mutate project-scoped resources and secrets through getOwnedProject/getOwnedEnvironment/getProjectForRole. because getProjectForRole returns the project whenever project.authId equals the caller authId before checking whether the caller is still an org member or satisfies the required role..

**Root Control** — `packages/convex/model/ownership/project.ts:23-32`

This `root_control` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await ctx.db.get(projectId);
    if (!project) return null;
    if (project.authId === authId) return project;
    if (!project.orgId) return null;

    const user = await ctx.db
        .query("users")
        .withIndex("by_authId", (q) => q.eq("authId", authId))
        .unique();
    if (!user) return null;
```

**Sink** — `packages/convex/environmentVariables.ts:193-202`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

**Sink** — `packages/convex/agentDeployments.ts:265-274`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;

```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Root Control** — `packages/convex/model/ownership/project.ts:23-32`

This `root_control` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await ctx.db.get(projectId);
    if (!project) return null;
    if (project.authId === authId) return project;
    if (!project.orgId) return null;

    const user = await ctx.db
        .query("users")
        .withIndex("by_authId", (q) => q.eq("authId", authId))
        .unique();
    if (!user) return null;
```

**Sink** — `packages/convex/environmentVariables.ts:193-202`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

**Sink** — `packages/convex/agentDeployments.ts:265-274`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;

```

#### Dataflow

WorkOS-authenticated Convex dashboard/API caller who originally created an org project. -\> getProjectForRole returns the project whenever project.authId equals the caller authId before checking whether the caller is still an org member or satisfies the required role. -\> Dashboard mutations/queries that reveal or mutate project-scoped resources and secrets through getOwnedProject/getOwnedEnvironment/getProjectForRole.

- **Source:** WorkOS-authenticated Convex dashboard/API caller who originally created an org project.

- **Sink:** Dashboard mutations/queries that reveal or mutate project-scoped resources and secrets through getOwnedProject/getOwnedEnvironment/getProjectForRole.

- **Outcome:** A removed or demoted non-owner project creator can retain project access, including updating/deleting projects, revealing environment variables, revealing/rotating runtime API keys, creating deploy keys, and accessing workspace/tool resources tied to the project.

**Root Control** — `packages/convex/model/ownership/project.ts:23-32`

This `root_control` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await ctx.db.get(projectId);
    if (!project) return null;
    if (project.authId === authId) return project;
    if (!project.orgId) return null;

    const user = await ctx.db
        .query("users")
        .withIndex("by_authId", (q) => q.eq("authId", authId))
        .unique();
    if (!user) return null;
```

**Sink** — `packages/convex/environmentVariables.ts:193-202`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const reveal = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        variableId: v.id("environmentVariables"),
    },
    returns: v.object({ value: v.string() }),
    handler: async (ctx, { projectId, environmentId, variableId }) => {
        // Check authenticated user
        const user = await authKit.getAuthUser(ctx);
```

**Sink** — `packages/convex/agentDeployments.ts:265-274`

This `sink` location supports `BROODS-DS-024` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const revealKeyForEnvironment = query({
    args: { projectId: v.id("projects"), environmentId: v.id("environments") },
    returns: v.union(v.string(), v.null()),
    handler: async (ctx, { projectId, environmentId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");

        const environment = await getOwnedEnvironment(ctx, authUser.id, environmentId);
        if (!environment || environment.projectId !== projectId) return null;

```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** WorkOS-authenticated Convex dashboard/API caller who originally created an org project.

- **Outcome:** A removed or demoted non-owner project creator can retain project access, including updating/deleting projects, revealing environment variables, revealing/rotating runtime API keys, creating deploy keys, and accessing workspace/tool resources tied to the project.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A removed or demoted non-owner project creator can retain project access, including updating/deleting projects, revealing environment variables, revealing/rotating runtime API keys, creating deploy keys, and accessing workspace/tool resources tied to the project.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-7"></a>

### [7] Scoped deploy keys can update or prune account-wide custom tools through service-token sync

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live Convex/account-manage/S3/runtime reproduction was attempted because the required service setup and secrets were unavailable.; Overwrite requires an account-wide tool name collision; prune deletion requires prune=true with at least one tool resource; runtime impact requires another agent/environment to use the affected tool.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/deployKeys.ts:1-5, packages/convex/cliSync.ts:110-149, packages/convex/cliHttp.ts:477-526, packages/convex/cliHttp.ts:726-745, apps/core/functions/account-manage/handler.ts:164-171, apps/core/functions/account-manage/handler.ts:638-674, apps/core/functions/account-manage/account-tools.ts:21-56, apps/core/functions/harness-processing/tools/index.ts:201-223, packages/convex/cliSync.ts:103-149, packages/convex/cliHttp.ts:48-70, packages/convex/cliHttp.ts:109-127, packages/convex/cliHttp.ts:437-449, packages/convex/cliHttp.ts:477-520, apps/core/functions/account-manage/handler.ts:164-171, apps/core/functions/account-manage/handler.ts:645-671, packages/convex/cliSync.ts:110-150, packages/convex/cliHttp.ts:42-70, packages/convex/cliHttp.ts:109-143, packages/convex/cliHttp.ts:437-525, packages/convex/cliHttp.ts:726-746, apps/core/functions/account-manage/handler.ts:638-675, apps/core/functions/account-manage/handler.ts:718-752, apps/core/functions/harness-processing/tools/index.ts:201-228, apps/core/functions/harness-processing/tools/custom-tool-executor.ts:320-340 |

#### Summary

Scoped deploy keys can update or prune account-wide custom tools through service-token sync. A deploy key scoped to one project/environment can patch an existing account tool by name or delete account tools absent from its manifest when prune is enabled. Agents in other environments using the affected tool id can execute the replaced uploaded tool bundle.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets A project/environment scoped deploy key reaches Convex manifest PUT after resolveCliAuth validates the route scope. reach Account tool creation, bundle update, metadata update, and optional prune/delete in account-manage. because The account-manage tool route excludes deployment runtime keys, but accepts the internal service token used by Convex sync. No project/environment ownership check is available at that route..

**Root Control** — `packages/convex/cliHttp.ts:477-486`

This `root_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncToolResources(
    accountId: string,
    manifest: CliManifest,
    prune: boolean,
): Promise<Record<string, string>> {
    const desired = manifest.resources.filter((entry) => entry.kind === "tool");
    if (desired.length === 0) return {};
    const existingResponse = await accountManageFetchWithServiceToken(accountId, "/accounts/me/tools", { method: "GET" });
    const existingPayload = await existingResponse.json() as {
        tools?: Array<{ toolId: string; name: string; status?: string }>;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

**Sink** — `apps/core/functions/account-manage/handler.ts:164-171`

This `sink` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfToolCollection = rawPath === "/accounts/me/tools";
        const selfToolMatch = rawPath.match(/^\/accounts\/me\/tools\/([^/]+)$/);
        if (selfToolCollection || selfToolMatch?.[1]) {
            // The Convex CLI sync pushes tool manifests with the account-scoped
            // service token. Deployment runtime keys are intentionally excluded:
            // they can run agents, not mutate uploaded account tools.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleToolRoute(method, account.accountId, selfToolMatch?.[1], event);
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Root Control** — `packages/convex/cliHttp.ts:477-486`

This `root_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncToolResources(
    accountId: string,
    manifest: CliManifest,
    prune: boolean,
): Promise<Record<string, string>> {
    const desired = manifest.resources.filter((entry) => entry.kind === "tool");
    if (desired.length === 0) return {};
    const existingResponse = await accountManageFetchWithServiceToken(accountId, "/accounts/me/tools", { method: "GET" });
    const existingPayload = await existingResponse.json() as {
        tools?: Array<{ toolId: string; name: string; status?: string }>;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

**Sink** — `apps/core/functions/account-manage/handler.ts:164-171`

This `sink` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfToolCollection = rawPath === "/accounts/me/tools";
        const selfToolMatch = rawPath.match(/^\/accounts\/me\/tools\/([^/]+)$/);
        if (selfToolCollection || selfToolMatch?.[1]) {
            // The Convex CLI sync pushes tool manifests with the account-scoped
            // service token. Deployment runtime keys are intentionally excluded:
            // they can run agents, not mutate uploaded account tools.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleToolRoute(method, account.accountId, selfToolMatch?.[1], event);
```

#### Dataflow

A project/environment scoped deploy key reaches Convex manifest PUT after resolveCliAuth validates the route scope. -\> The account-manage tool route excludes deployment runtime keys, but accepts the internal service token used by Convex sync. No project/environment ownership check is available at that route. -\> Account tool creation, bundle update, metadata update, and optional prune/delete in account-manage.

- **Source:** A project/environment scoped deploy key reaches Convex manifest PUT after resolveCliAuth validates the route scope.

- **Sink:** Account tool creation, bundle update, metadata update, and optional prune/delete in account-manage.

- **Outcome:** A deploy key scoped to one project/environment can patch an existing account tool by name or delete account tools absent from its manifest when prune is enabled. Agents in other environments using the affected tool id can execute the replaced uploaded tool bundle.

**Root Control** — `packages/convex/cliHttp.ts:477-486`

This `root_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncToolResources(
    accountId: string,
    manifest: CliManifest,
    prune: boolean,
): Promise<Record<string, string>> {
    const desired = manifest.resources.filter((entry) => entry.kind === "tool");
    if (desired.length === 0) return {};
    const existingResponse = await accountManageFetchWithServiceToken(accountId, "/accounts/me/tools", { method: "GET" });
    const existingPayload = await existingResponse.json() as {
        tools?: Array<{ toolId: string; name: string; status?: string }>;
```

**Closest Control** — `packages/convex/cliHttp.ts:726-735`

This `closest_control` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function accountManageFetchWithServiceToken(accountId: string, path: string, init: RequestInit): Promise<Response> {
    const baseUrl = process.env.BROODS_ACCOUNT_MANAGE_URL;
    const token = process.env.BROODS_SERVICE_AUTH_SECRET;
    if (!baseUrl || !token) {
        throw new Error("BROODS_ACCOUNT_MANAGE_URL and BROODS_SERVICE_AUTH_SECRET are required");
    }
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
        ...init,
        headers: {
            "Content-Type": "application/json",
```

**Sink** — `apps/core/functions/account-manage/handler.ts:164-171`

This `sink` location supports `BROODS-DS-015` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfToolCollection = rawPath === "/accounts/me/tools";
        const selfToolMatch = rawPath.match(/^\/accounts\/me\/tools\/([^/]+)$/);
        if (selfToolCollection || selfToolMatch?.[1]) {
            // The Convex CLI sync pushes tool manifests with the account-scoped
            // service token. Deployment runtime keys are intentionally excluded:
            // they can run agents, not mutate uploaded account tools.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleToolRoute(method, account.accountId, selfToolMatch?.[1], event);
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A project/environment scoped deploy key reaches Convex manifest PUT after resolveCliAuth validates the route scope.

- **Outcome:** A deploy key scoped to one project/environment can patch an existing account tool by name or delete account tools absent from its manifest when prune is enabled. Agents in other environments using the affected tool id can execute the replaced uploaded tool bundle.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A deploy key scoped to one project/environment can patch an existing account tool by name or delete account tools absent from its manifest when prune is enabled. Agents in other environments using the affected tool id can execute the replaced uploaded tool bundle.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-8"></a>

### [8] Scoped deploy-key cron sync can update account-wide cron jobs by name

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live account-manage/EventBridge/Convex reproduction was attempted because the required service setup and secrets were unavailable.; Update requires a cron name collision; DELETE requires knowing or guessing the target cron name.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/deployKeys.ts:1-5, packages/convex/cliSync.ts:110-149, packages/convex/cliHttp.ts:141-143, packages/convex/cliHttp.ts:748-760, packages/convex/cliHttp.ts:577-610, packages/convex/cliHttp.ts:601-606, packages/convex/cliHttp.ts:726-745, apps/core/functions/account-manage/handler.ts:154-159, apps/core/functions/account-manage/handler.ts:421-491, packages/convex/cliSync.ts:103-149, packages/convex/cliHttp.ts:48-70, packages/convex/cliHttp.ts:226-230, packages/convex/cliHttp.ts:762-768, apps/core/functions/account-manage/handler.ts:154-160, apps/core/functions/_shared/auth.ts:48-57, packages/convex/cliSync.ts:125-149, packages/convex/cliHttp.ts:141-143, packages/convex/cliHttp.ts:726-759, packages/convex/cliHttp.ts:577-606, packages/convex/cliHttp.ts:762-768, packages/convex/cliSync.ts:110-150, packages/convex/cliHttp.ts:42-70, packages/convex/cliHttp.ts:226-230, packages/convex/cliHttp.ts:762-769, apps/core/functions/account-manage/handler.ts:421-443, apps/core/functions/account-manage/handler.ts:481-488 |

#### Summary

Scoped deploy-key cron sync can update account-wide cron jobs by name. A scoped deploy key can update an existing account cron job with a colliding name, potentially retargeting or disabling scheduled work belonging to another environment in the same account.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets A deploy key scoped to a single project/environment is accepted for manifest PUT after route-level scope enforcement. reach PATCH /accounts/me/crons/{cronId} through handleCronRoute updates schedule, target agent id, events, status, and related cron metadata. because Prune deletion is constrained to generated environment agent ids, but the update path happens before prune and matches only by cron name across the account-wide list..

**Root Control** — `packages/convex/cliHttp.ts:141-143`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
            const cronIds = forwardToken
                ? await syncCrons(forwardToken, syncManifest, result.ids, body.prune === true)
                : await syncCronsWithServiceToken(accountId, syncManifest, result.ids, body.prune === true);
```

**Root Control** — `packages/convex/cliHttp.ts:748-757`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithServiceToken(
    accountId: string,
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
): Promise<Record<string, string>> {
    return syncCronsWithFetch(
        manifest,
        ids,
        prune,
```

**Root Control** — `packages/convex/cliHttp.ts:577-586`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithFetch(
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
    fetchCron: (path: string, init: RequestInit) => Promise<Response>,
): Promise<Record<string, string>> {
    const desired = desiredCrons(manifest, ids.agents ?? {});
    if (desired.length === 0 && prune !== true) return {};
    const existing = await listCronsWithFetch(fetchCron);
    const existingByName = new Map(existing.map((job) => [job.name, job]));
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Root Control** — `packages/convex/cliHttp.ts:141-143`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
            const cronIds = forwardToken
                ? await syncCrons(forwardToken, syncManifest, result.ids, body.prune === true)
                : await syncCronsWithServiceToken(accountId, syncManifest, result.ids, body.prune === true);
```

**Root Control** — `packages/convex/cliHttp.ts:748-757`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithServiceToken(
    accountId: string,
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
): Promise<Record<string, string>> {
    return syncCronsWithFetch(
        manifest,
        ids,
        prune,
```

**Root Control** — `packages/convex/cliHttp.ts:577-586`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithFetch(
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
    fetchCron: (path: string, init: RequestInit) => Promise<Response>,
): Promise<Record<string, string>> {
    const desired = desiredCrons(manifest, ids.agents ?? {});
    if (desired.length === 0 && prune !== true) return {};
    const existing = await listCronsWithFetch(fetchCron);
    const existingByName = new Map(existing.map((job) => [job.name, job]));
```

#### Dataflow

A deploy key scoped to a single project/environment is accepted for manifest PUT after route-level scope enforcement. -\> Prune deletion is constrained to generated environment agent ids, but the update path happens before prune and matches only by cron name across the account-wide list. -\> PATCH /accounts/me/crons/{cronId} through handleCronRoute updates schedule, target agent id, events, status, and related cron metadata.

- **Source:** A deploy key scoped to a single project/environment is accepted for manifest PUT after route-level scope enforcement.

- **Sink:** PATCH /accounts/me/crons/{cronId} through handleCronRoute updates schedule, target agent id, events, status, and related cron metadata.

- **Outcome:** A scoped deploy key can update an existing account cron job with a colliding name, potentially retargeting or disabling scheduled work belonging to another environment in the same account.

**Root Control** — `packages/convex/cliHttp.ts:141-143`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
            const cronIds = forwardToken
                ? await syncCrons(forwardToken, syncManifest, result.ids, body.prune === true)
                : await syncCronsWithServiceToken(accountId, syncManifest, result.ids, body.prune === true);
```

**Root Control** — `packages/convex/cliHttp.ts:748-757`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithServiceToken(
    accountId: string,
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
): Promise<Record<string, string>> {
    return syncCronsWithFetch(
        manifest,
        ids,
        prune,
```

**Root Control** — `packages/convex/cliHttp.ts:577-586`

This `root_control` location supports `BROODS-DS-016` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function syncCronsWithFetch(
    manifest: CliManifest,
    ids: GeneratedIds,
    prune: boolean,
    fetchCron: (path: string, init: RequestInit) => Promise<Response>,
): Promise<Record<string, string>> {
    const desired = desiredCrons(manifest, ids.agents ?? {});
    if (desired.length === 0 && prune !== true) return {};
    const existing = await listCronsWithFetch(fetchCron);
    const existingByName = new Map(existing.map((job) => [job.name, job]));
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A deploy key scoped to a single project/environment is accepted for manifest PUT after route-level scope enforcement.

- **Outcome:** A scoped deploy key can update an existing account cron job with a colliding name, potentially retargeting or disabling scheduled work belonging to another environment in the same account.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A scoped deploy key can update an existing account cron job with a colliding name, potentially retargeting or disabling scheduled work belonging to another environment in the same account.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-9"></a>

### [9] Scoped deploy and CLI tokens can reveal environment secrets and runtime keys

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live CLI HTTP request was executed because the Convex HTTP action/runtime was unavailable.; Product policy may intentionally permit CI deploy keys to read same-environment secrets, but repository comments and owner-gated docs make that at least a privilege-expansion risk.. |
| Category | Authorization bypass / secret exposure |
| CWE | CWE-862, CWE-200 |
| Affected lines | packages/convex/deployKeys.ts:1-6, packages/convex/deployKeys.ts:76-130, packages/convex/cliSync.ts:110-150, packages/convex/cliHttp.ts:88-106, packages/convex/cliHttp.ts:185-197, packages/convex/cliSync.ts:538-596, apps/dashboard/app/(main)/\[projectId\]/settings/components/DeployKeysPanel.tsx:1-4, apps/dashboard/app/(main)/\[projectId\]/settings/components/DeployKeysPanel.tsx:79-89, packages/convex/cliSync.ts:125-149, packages/convex/cliSync.ts:230-290 |

#### Summary

Scoped deploy and CLI tokens can reveal environment secrets and runtime keys. A credential intended for deployment automation may be enough to exfiltrate all stored environment secrets for that environment and recover a runtime API key. If deploy keys are issued to CI/CD or third-party systems with narrower expected privileges than environment-secret reveal, compromise of that key becomes a broader secret-disclosure incident.

#### Root Cause

The violated invariant is that `Authorization bypass / secret exposure` controls must be enforced at the server-side boundary. The implementation lets The public dashboard CLI proxy forwards bearer-authenticated CLI HTTP requests to Convex; resolveCliAuth accepts project/environment-scoped deploy keys and exchanged CLI tokens for matching routes. reach GET /api/cli/projects/{project}/environments/{environment}/env/{name} calls getEnvBySecretHash with the account secret hash resolved from the scoped token and returns the decrypted plaintext value; GET runtime-key similarly returns the environment runtime API key. because Deploy keys are bound to one project/environment and created by a project admin; environment variable reveal inserts an audit row with revealedByDeployKeyId/CLI token metadata..

**Closest Control** — `packages/convex/cliSync.ts:110-119`

This `closest_control` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const resolveCliAuth = internalQuery({
    args: { tokenHash: v.string(), project: v.string(), environment: v.string() },
    returns: v.union(v.null(), v.object({
        accountId: v.id("accounts"),
        secretHash: v.string(),
        scoped: v.boolean(),
        deployKeyId: v.optional(v.id("deployKeys")),
    })),
    handler: async (ctx, args) => {
        const { tokenHash, project, environment } = args;
```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliHttp.ts:185-194`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "env" && req.method === "GET") {
            const result = await ctx.runMutation(internal.cliSync.getEnvBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
                name: route.name,
                revealedByCliTokenId: "cliTokenId" in authResult ? authResult.cliTokenId : undefined,
                revealedByCliAuthId: "cliAuthId" in authResult ? authResult.cliAuthId : undefined,
                revealedByDeployKeyId: "deployKeyId" in authResult ? authResult.deployKeyId : undefined,
            });
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Closest Control** — `packages/convex/cliSync.ts:110-119`

This `closest_control` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const resolveCliAuth = internalQuery({
    args: { tokenHash: v.string(), project: v.string(), environment: v.string() },
    returns: v.union(v.null(), v.object({
        accountId: v.id("accounts"),
        secretHash: v.string(),
        scoped: v.boolean(),
        deployKeyId: v.optional(v.id("deployKeys")),
    })),
    handler: async (ctx, args) => {
        const { tokenHash, project, environment } = args;
```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliHttp.ts:185-194`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "env" && req.method === "GET") {
            const result = await ctx.runMutation(internal.cliSync.getEnvBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
                name: route.name,
                revealedByCliTokenId: "cliTokenId" in authResult ? authResult.cliTokenId : undefined,
                revealedByCliAuthId: "cliAuthId" in authResult ? authResult.cliAuthId : undefined,
                revealedByDeployKeyId: "deployKeyId" in authResult ? authResult.deployKeyId : undefined,
            });
```

#### Dataflow

The public dashboard CLI proxy forwards bearer-authenticated CLI HTTP requests to Convex; resolveCliAuth accepts project/environment-scoped deploy keys and exchanged CLI tokens for matching routes. -\> Deploy keys are bound to one project/environment and created by a project admin; environment variable reveal inserts an audit row with revealedByDeployKeyId/CLI token metadata. -\> GET /api/cli/projects/{project}/environments/{environment}/env/{name} calls getEnvBySecretHash with the account secret hash resolved from the scoped token and returns the decrypted plaintext value; GET runtime-key similarly returns the environment runtime API key.

- **Source:** The public dashboard CLI proxy forwards bearer-authenticated CLI HTTP requests to Convex; resolveCliAuth accepts project/environment-scoped deploy keys and exchanged CLI tokens for matching routes.

- **Sink:** GET /api/cli/projects/{project}/environments/{environment}/env/{name} calls getEnvBySecretHash with the account secret hash resolved from the scoped token and returns the decrypted plaintext value; GET runtime-key similarly returns the environment runtime API key.

- **Outcome:** A credential intended for deployment automation may be enough to exfiltrate all stored environment secrets for that environment and recover a runtime API key. If deploy keys are issued to CI/CD or third-party systems with narrower expected privileges than environment-secret reveal, compromise of that key becomes a broader secret-disclosure incident.

**Closest Control** — `packages/convex/cliSync.ts:110-119`

This `closest_control` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const resolveCliAuth = internalQuery({
    args: { tokenHash: v.string(), project: v.string(), environment: v.string() },
    returns: v.union(v.null(), v.object({
        accountId: v.id("accounts"),
        secretHash: v.string(),
        scoped: v.boolean(),
        deployKeyId: v.optional(v.id("deployKeys")),
    })),
    handler: async (ctx, args) => {
        const { tokenHash, project, environment } = args;
```

**Sink** — `packages/convex/cliHttp.ts:88-97`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "runtimeKey" && req.method === "GET") {
            // Reconnect path: recover the existing runtime key (minting one if the
            // environment has none yet) so the CLI can write BROODS_API_KEY
            // without a redeploy.
            const deployment = await ctx.runMutation(internal.cliSync.ensureRuntimeKeyBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
            });

```

**Sink** — `packages/convex/cliHttp.ts:185-194`

This `sink` location supports `BROODS-DS-023` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        if (route.kind === "env" && req.method === "GET") {
            const result = await ctx.runMutation(internal.cliSync.getEnvBySecretHash, {
                secretHash: secretHash,
                project: route.project,
                environment: route.environment,
                name: route.name,
                revealedByCliTokenId: "cliTokenId" in authResult ? authResult.cliTokenId : undefined,
                revealedByCliAuthId: "cliAuthId" in authResult ? authResult.cliAuthId : undefined,
                revealedByDeployKeyId: "deployKeyId" in authResult ? authResult.deployKeyId : undefined,
            });
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** The public dashboard CLI proxy forwards bearer-authenticated CLI HTTP requests to Convex; resolveCliAuth accepts project/environment-scoped deploy keys and exchanged CLI tokens for matching routes.

- **Outcome:** A credential intended for deployment automation may be enough to exfiltrate all stored environment secrets for that environment and recover a runtime API key. If deploy keys are issued to CI/CD or third-party systems with narrower expected privileges than environment-secret reveal, compromise of that key becomes a broader secret-disclosure incident.

#### Severity

**High** — Attack-path analysis rated impact `high` and likelihood `high`. A credential intended for deployment automation may be enough to exfiltrate all stored environment secrets for that environment and recover a runtime API key. If deploy keys are issued to CI/CD or third-party systems with narrower expected privileges than environment-secret reveal, compromise of that key becomes a broader secret-disclosure incident.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-10"></a>

### [10] Environment creation and production initialization allow member-level cloning and promotion

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live dashboard workflow was executed.; Whether cloned encrypted env-variable rows can later be revealed by the same member depends on DS-001/DS-023 style reveal paths, which separately survive validation.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | packages/convex/environment.ts:1-2, packages/convex/environment.ts:405-453, packages/convex/environment.ts:456-517, packages/convex/environment.ts:59-173, packages/convex/environment.ts:304-315, packages/convex/environment.ts:521-532 |

#### Summary

Environment creation and production initialization allow member-level cloning and promotion. A low-privilege member can create new environments, clone sensitive runtime architecture, and initialize or overwrite the production environment from a source environment. That can stage unauthorized agent/tool/runtime changes and clone secret-bearing environment rows across environments.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets Authenticated WorkOS org project member with projectId and source environment id. reach duplicateEnvironmentContents deep-copies agent configs, canvas layout, tool services, and encrypted environment variable rows; initializeProduction can create/update the Production environment. because environment.create and initializeProduction use getOwnedProject/getOwnedEnvironment with no required role, while list and delete use admin checks..

**Sink** — `packages/convex/environment.ts:59-68`

This `sink` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Deep-copies every resource scoped to `sourceEnvironmentId` into `targetEnvironmentId`:
 * agent configs (each with a fresh broods `agents` row), the canvas layout
 * (remapping node references to the cloned configs), tool services, and env vars.
 * Subagent allow-lists are remapped onto the cloned agents so agent→agent calls stay
 * within the new environment.
 */
async function duplicateEnvironmentContents(
    ctx: MutationCtx,
    authId: string,
```

**Source** — `packages/convex/environment.ts:1-2`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Public environment queries and mutations scoped to a project owner.
```

**Source** — `packages/convex/environment.ts:405-414`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const create = mutation({
    args: {
        projectId: v.id("projects"),
        name: v.string(),
        duplicateFromId: v.optional(v.id("environments")),
    },
    returns: v.id("environments"),
    handler: async (ctx, { projectId, name, duplicateFromId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Sink** — `packages/convex/environment.ts:59-68`

This `sink` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Deep-copies every resource scoped to `sourceEnvironmentId` into `targetEnvironmentId`:
 * agent configs (each with a fresh broods `agents` row), the canvas layout
 * (remapping node references to the cloned configs), tool services, and env vars.
 * Subagent allow-lists are remapped onto the cloned agents so agent→agent calls stay
 * within the new environment.
 */
async function duplicateEnvironmentContents(
    ctx: MutationCtx,
    authId: string,
```

**Source** — `packages/convex/environment.ts:1-2`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Public environment queries and mutations scoped to a project owner.
```

**Source** — `packages/convex/environment.ts:405-414`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const create = mutation({
    args: {
        projectId: v.id("projects"),
        name: v.string(),
        duplicateFromId: v.optional(v.id("environments")),
    },
    returns: v.id("environments"),
    handler: async (ctx, { projectId, name, duplicateFromId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");
```

#### Dataflow

Authenticated WorkOS org project member with projectId and source environment id. -\> environment.create and initializeProduction use getOwnedProject/getOwnedEnvironment with no required role, while list and delete use admin checks. -\> duplicateEnvironmentContents deep-copies agent configs, canvas layout, tool services, and encrypted environment variable rows; initializeProduction can create/update the Production environment.

- **Source:** Authenticated WorkOS org project member with projectId and source environment id.

- **Sink:** duplicateEnvironmentContents deep-copies agent configs, canvas layout, tool services, and encrypted environment variable rows; initializeProduction can create/update the Production environment.

- **Outcome:** A low-privilege member can create new environments, clone sensitive runtime architecture, and initialize or overwrite the production environment from a source environment. That can stage unauthorized agent/tool/runtime changes and clone secret-bearing environment rows across environments.

**Sink** — `packages/convex/environment.ts:59-68`

This `sink` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Deep-copies every resource scoped to `sourceEnvironmentId` into `targetEnvironmentId`:
 * agent configs (each with a fresh broods `agents` row), the canvas layout
 * (remapping node references to the cloned configs), tool services, and env vars.
 * Subagent allow-lists are remapped onto the cloned agents so agent→agent calls stay
 * within the new environment.
 */
async function duplicateEnvironmentContents(
    ctx: MutationCtx,
    authId: string,
```

**Source** — `packages/convex/environment.ts:1-2`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Public environment queries and mutations scoped to a project owner.
```

**Source** — `packages/convex/environment.ts:405-414`

This `source` location supports `BROODS-DS-026` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const create = mutation({
    args: {
        projectId: v.id("projects"),
        name: v.string(),
        duplicateFromId: v.optional(v.id("environments")),
    },
    returns: v.id("environments"),
    handler: async (ctx, { projectId, name, duplicateFromId }) => {
        const authUser = await authKit.getAuthUser(ctx);
        if (!authUser) throw new Error("User not found or not authenticated");
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Authenticated WorkOS org project member with projectId and source environment id.

- **Outcome:** A low-privilege member can create new environments, clone sensitive runtime architecture, and initialize or overwrite the production environment from a source environment. That can stage unauthorized agent/tool/runtime changes and clone secret-bearing environment rows across environments.

#### Severity

**Medium** — Attack-path analysis rated impact `medium` and likelihood `high`. A low-privilege member can create new environments, clone sensitive runtime architecture, and initialize or overwrite the production environment from a source environment. That can stage unauthorized agent/tool/runtime changes and clone secret-bearing environment rows across environments.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-11"></a>

### [11] Endpoint runtime keys can read observability for every endpoint in the same environment

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static source/control/sink validation; runtime reproduction not attempted because NATS/Loki/Tempo/core deployment infrastructure is unavailable with proof gaps: No live NATS/Loki/Tempo stream with two endpoints was exercised.; Final impact depends on environments with multiple endpoints whose runtime keys should not share observability.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | apps/core/functions/harness-processing/integrations.ts:386-400, apps/gateway/src/index.ts:929-954, apps/core/functions/_shared/nats.ts:340-356, apps/core/functions/_shared/nats.ts:463-492, apps/gateway/src/index.ts:961-993, apps/gateway/src/index.ts:653-672, apps/gateway/src/index.ts:735-751 |

#### Summary

Endpoint runtime keys can read observability for every endpoint in the same environment. Potential disclosure of other agents/endpoints' prompts, tool names, errors, conversation keys, metadata, and operational logs/traces within the same account project/environment.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets Authorization bearer token or token query parameter on /v1/\<project\>/\<env\>/observability/ws. reach Gateway NATS/Loki/Tempo observability streams and backfill responses. because Core requires auth.kind === deployment and returns the endpoint ID of that key; observability websocket path checks project/environment but not endpoint..

**Live Subscription Sink** — `apps/gateway/src/index.ts:929-938`

This `live_subscription_sink` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function startLiveSubscription(
  socket: Bun.ServerWebSocket<ObservabilityGatewayData>,
  scope: ObservabilityScope,
  stream: "logs" | "traces",
  state: ObservabilitySocketState,
): Promise<boolean> {
  try {
    const connection = await getNatsConnection();
    const messages = await readObservabilityStream({
      connection: connection,
```

**Source Scope Resolution** — `apps/core/functions/harness-processing/integrations.ts:386-395`

This `source_scope_resolution` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Scope resolution for the realtime observability gateway. The gateway calls
  // this server-side with the client's runtime key to learn which NATS subjects
  // and Loki/Tempo labels it may stream. Scope comes from the key, never the
  // client, so a deployment key is required and the response is its own scope.
  if (isObservabilityScopePath(event.rawPath)) {
    if (auth?.kind !== "deployment") {
      return unauthorizedResponse();
    }

    return jsonResponse(200, {
```

**Wildcard Control Gap** — `apps/core/functions/_shared/nats.ts:340-349`

This `wildcard_control_gap` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function readObservabilityStream(options: {
  connection: NatsConnection;
  stream: "logs" | "traces";
  accountId: string;
  project: string;
  env: string;
  startTime?: string;
}): Promise<ConsumerMessages> {
  await ensureObservabilityStream(options.connection);
  const js = options.connection.jetstream();
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation; runtime reproduction not attempted because NATS/Loki/Tempo/core deployment infrastructure is unavailable

**Live Subscription Sink** — `apps/gateway/src/index.ts:929-938`

This `live_subscription_sink` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function startLiveSubscription(
  socket: Bun.ServerWebSocket<ObservabilityGatewayData>,
  scope: ObservabilityScope,
  stream: "logs" | "traces",
  state: ObservabilitySocketState,
): Promise<boolean> {
  try {
    const connection = await getNatsConnection();
    const messages = await readObservabilityStream({
      connection: connection,
```

**Source Scope Resolution** — `apps/core/functions/harness-processing/integrations.ts:386-395`

This `source_scope_resolution` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Scope resolution for the realtime observability gateway. The gateway calls
  // this server-side with the client's runtime key to learn which NATS subjects
  // and Loki/Tempo labels it may stream. Scope comes from the key, never the
  // client, so a deployment key is required and the response is its own scope.
  if (isObservabilityScopePath(event.rawPath)) {
    if (auth?.kind !== "deployment") {
      return unauthorizedResponse();
    }

    return jsonResponse(200, {
```

**Wildcard Control Gap** — `apps/core/functions/_shared/nats.ts:340-349`

This `wildcard_control_gap` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function readObservabilityStream(options: {
  connection: NatsConnection;
  stream: "logs" | "traces";
  accountId: string;
  project: string;
  env: string;
  startTime?: string;
}): Promise<ConsumerMessages> {
  await ensureObservabilityStream(options.connection);
  const js = options.connection.jetstream();
```

#### Dataflow

Authorization bearer token or token query parameter on /v1/\<project\>/\<env\>/observability/ws. -\> Core requires auth.kind === deployment and returns the endpoint ID of that key; observability websocket path checks project/environment but not endpoint. -\> Gateway NATS/Loki/Tempo observability streams and backfill responses.

- **Source:** Authorization bearer token or token query parameter on /v1/\<project\>/\<env\>/observability/ws.

- **Sink:** Gateway NATS/Loki/Tempo observability streams and backfill responses.

- **Outcome:** Potential disclosure of other agents/endpoints' prompts, tool names, errors, conversation keys, metadata, and operational logs/traces within the same account project/environment.

**Live Subscription Sink** — `apps/gateway/src/index.ts:929-938`

This `live_subscription_sink` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function startLiveSubscription(
  socket: Bun.ServerWebSocket<ObservabilityGatewayData>,
  scope: ObservabilityScope,
  stream: "logs" | "traces",
  state: ObservabilitySocketState,
): Promise<boolean> {
  try {
    const connection = await getNatsConnection();
    const messages = await readObservabilityStream({
      connection: connection,
```

**Source Scope Resolution** — `apps/core/functions/harness-processing/integrations.ts:386-395`

This `source_scope_resolution` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Scope resolution for the realtime observability gateway. The gateway calls
  // this server-side with the client's runtime key to learn which NATS subjects
  // and Loki/Tempo labels it may stream. Scope comes from the key, never the
  // client, so a deployment key is required and the response is its own scope.
  if (isObservabilityScopePath(event.rawPath)) {
    if (auth?.kind !== "deployment") {
      return unauthorizedResponse();
    }

    return jsonResponse(200, {
```

**Wildcard Control Gap** — `apps/core/functions/_shared/nats.ts:340-349`

This `wildcard_control_gap` location supports `BROODS-DS-031` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function readObservabilityStream(options: {
  connection: NatsConnection;
  stream: "logs" | "traces";
  accountId: string;
  project: string;
  env: string;
  startTime?: string;
}): Promise<ConsumerMessages> {
  await ensureObservabilityStream(options.connection);
  const js = options.connection.jetstream();
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Authorization bearer token or token query parameter on /v1/\<project\>/\<env\>/observability/ws.

- **Outcome:** Potential disclosure of other agents/endpoints' prompts, tool names, errors, conversation keys, metadata, and operational logs/traces within the same account project/environment.

#### Severity

**Medium** — Attack-path analysis rated impact `medium` and likelihood `high`. Potential disclosure of other agents/endpoints' prompts, tool names, errors, conversation keys, metadata, and operational logs/traces within the same account project/environment.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-12"></a>

### [12] Canvas and CLI sandbox config writes bypass Kubernetes option validation

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: No live Convex mutation or Kubernetes sandbox launch was performed.; Exact impact from setting managed Kubernetes options depends on deployed cluster RBAC, allowed namespaces, available service accounts, and production kubeconfig handling.. |
| Category | Sandbox or workspace isolation bypass |
| CWE | CWE-284 |
| Affected lines | packages/convex/canvas.ts:14-26, packages/convex/canvas.ts:252-299, packages/convex/canvas.ts:379-407, packages/convex/cliSync.ts:917-1007, apps/core/functions/_shared/storage/sandbox-config.ts:333-372, apps/core/functions/_shared/storage/convex/index.ts:456-466, apps/core/functions/_shared/storage/convex/index.ts:501-545, apps/core/functions/_shared/workspaces.ts:67-85, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:109-116, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:387-432, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:726-763 |

#### Summary

Canvas and CLI sandbox config writes bypass Kubernetes option validation. Tenant-controlled sandbox rows can carry Kubernetes control-plane fields that the service explicitly intended to manage centrally. Depending on cluster RBAC and deployment defaults, this can let a tenant choose an unintended namespace, pod image, image pull secret, service account, or privileged S3 FUSE mount path, potentially bypassing sandbox hardening and pod-identity/S3 access boundaries. Centralized validation should confirm the exact cluster permissions and which direct-write paths are reachable in production.

#### Root Cause

The violated invariant is that `Sandbox or workspace isolation bypass` controls must be enforced at the server-side boundary. The implementation lets An authenticated project owner through canvas saveLayout, or a CLI/deploy sync path with account authority, submits sandbox node/resource config that is written directly to the Convex sandboxConfigs table. reach resolveAgentRuntime loads the stored sandbox config by account and the KubernetesSandboxExecutor consumes config.options to select kubeconfig/kubeconfigSsmParam, namespace, image, serviceAccountName, imagePullSecrets, mountAwsS3Buckets, workspaceBucketName, and persistent volume knobs. because Canvas and CLI sync write encrypted sandboxConfigs directly without normalizeSandboxConfig/validateProviderOptions..

**Savelayout Source Authentication And Materialization** — `packages/convex/canvas.ts:379-388`

This `saveLayout source authentication and materialization` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const saveLayout = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        nodes: v.array(canvasNodeValidator),
        edges: v.array(canvasEdgeValidator),
    },
    returns: saveLayoutResult,
    handler: async (ctx, { projectId, environmentId, nodes, edges }) => {
        const authUser = await authKit.getAuthUser(ctx);
```

**Cli Sync Stores Sandbox Resources Directly** — `packages/convex/cliSync.ts:917-926`

This `CLI sync stores sandbox resources directly` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const sandboxes = resources.filter((entry) => entry.kind === "sandbox");
    if (sandboxes.length === 0) return ids;

    // sandboxConfigs is a shared SaaS table owned by broods: the blob is
    // stored encrypted at rest (envVars/options may carry provider secrets).
    const secret = process.env.ACCOUNT_CONFIG_ENCRYPTION_SECRET;
    if (!secret) {
        throw new Error("ACCOUNT_CONFIG_ENCRYPTION_SECRET is required to sync sandbox configs");
    }
    const existing = await ctx.db
```

**Canvas Accepts Arbitrary Node Data** — `packages/convex/canvas.ts:14-23`

This `Canvas accepts arbitrary node data` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
const canvasNodeValidator = v.object({
    id: v.string(),
    type: v.union(
        v.literal("agent"),
        v.literal("database"),
        v.literal("sandbox"),
        v.literal("workspace"),
        v.literal("tool"),
        v.literal("skill"),
    ),
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Savelayout Source Authentication And Materialization** — `packages/convex/canvas.ts:379-388`

This `saveLayout source authentication and materialization` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const saveLayout = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        nodes: v.array(canvasNodeValidator),
        edges: v.array(canvasEdgeValidator),
    },
    returns: saveLayoutResult,
    handler: async (ctx, { projectId, environmentId, nodes, edges }) => {
        const authUser = await authKit.getAuthUser(ctx);
```

**Cli Sync Stores Sandbox Resources Directly** — `packages/convex/cliSync.ts:917-926`

This `CLI sync stores sandbox resources directly` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const sandboxes = resources.filter((entry) => entry.kind === "sandbox");
    if (sandboxes.length === 0) return ids;

    // sandboxConfigs is a shared SaaS table owned by broods: the blob is
    // stored encrypted at rest (envVars/options may carry provider secrets).
    const secret = process.env.ACCOUNT_CONFIG_ENCRYPTION_SECRET;
    if (!secret) {
        throw new Error("ACCOUNT_CONFIG_ENCRYPTION_SECRET is required to sync sandbox configs");
    }
    const existing = await ctx.db
```

**Canvas Accepts Arbitrary Node Data** — `packages/convex/canvas.ts:14-23`

This `Canvas accepts arbitrary node data` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
const canvasNodeValidator = v.object({
    id: v.string(),
    type: v.union(
        v.literal("agent"),
        v.literal("database"),
        v.literal("sandbox"),
        v.literal("workspace"),
        v.literal("tool"),
        v.literal("skill"),
    ),
```

#### Dataflow

An authenticated project owner through canvas saveLayout, or a CLI/deploy sync path with account authority, submits sandbox node/resource config that is written directly to the Convex sandboxConfigs table. -\> Canvas and CLI sync write encrypted sandboxConfigs directly without normalizeSandboxConfig/validateProviderOptions. -\> resolveAgentRuntime loads the stored sandbox config by account and the KubernetesSandboxExecutor consumes config.options to select kubeconfig/kubeconfigSsmParam, namespace, image, serviceAccountName, imagePullSecrets, mountAwsS3Buckets, workspaceBucketName, and persistent volume knobs.

- **Source:** An authenticated project owner through canvas saveLayout, or a CLI/deploy sync path with account authority, submits sandbox node/resource config that is written directly to the Convex sandboxConfigs table.

- **Sink:** resolveAgentRuntime loads the stored sandbox config by account and the KubernetesSandboxExecutor consumes config.options to select kubeconfig/kubeconfigSsmParam, namespace, image, serviceAccountName, imagePullSecrets, mountAwsS3Buckets, workspaceBucketName, and persistent volume knobs.

- **Outcome:** Tenant-controlled sandbox rows can carry Kubernetes control-plane fields that the service explicitly intended to manage centrally. Depending on cluster RBAC and deployment defaults, this can let a tenant choose an unintended namespace, pod image, image pull secret, service account, or privileged S3 FUSE mount path, potentially bypassing sandbox hardening and pod-identity/S3 access boundaries. Centralized validation should confirm the exact cluster permissions and which direct-write paths are reachable in production.

**Savelayout Source Authentication And Materialization** — `packages/convex/canvas.ts:379-388`

This `saveLayout source authentication and materialization` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const saveLayout = mutation({
    args: {
        projectId: v.id("projects"),
        environmentId: v.id("environments"),
        nodes: v.array(canvasNodeValidator),
        edges: v.array(canvasEdgeValidator),
    },
    returns: saveLayoutResult,
    handler: async (ctx, { projectId, environmentId, nodes, edges }) => {
        const authUser = await authKit.getAuthUser(ctx);
```

**Cli Sync Stores Sandbox Resources Directly** — `packages/convex/cliSync.ts:917-926`

This `CLI sync stores sandbox resources directly` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const sandboxes = resources.filter((entry) => entry.kind === "sandbox");
    if (sandboxes.length === 0) return ids;

    // sandboxConfigs is a shared SaaS table owned by broods: the blob is
    // stored encrypted at rest (envVars/options may carry provider secrets).
    const secret = process.env.ACCOUNT_CONFIG_ENCRYPTION_SECRET;
    if (!secret) {
        throw new Error("ACCOUNT_CONFIG_ENCRYPTION_SECRET is required to sync sandbox configs");
    }
    const existing = await ctx.db
```

**Canvas Accepts Arbitrary Node Data** — `packages/convex/canvas.ts:14-23`

This `Canvas accepts arbitrary node data` location supports `BROODS-DS-017` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
const canvasNodeValidator = v.object({
    id: v.string(),
    type: v.union(
        v.literal("agent"),
        v.literal("database"),
        v.literal("sandbox"),
        v.literal("workspace"),
        v.literal("tool"),
        v.literal("skill"),
    ),
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An authenticated project owner through canvas saveLayout, or a CLI/deploy sync path with account authority, submits sandbox node/resource config that is written directly to the Convex sandboxConfigs table.

- **Outcome:** Tenant-controlled sandbox rows can carry Kubernetes control-plane fields that the service explicitly intended to manage centrally. Depending on cluster RBAC and deployment defaults, this can let a tenant choose an unintended namespace, pod image, image pull secret, service account, or privileged S3 FUSE mount path, potentially bypassing sandbox hardening and pod-identity/S3 access boundaries. Centralized validation should confirm the exact cluster permissions and which direct-write paths are reachable in production.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `medium`. Tenant-controlled sandbox rows can carry Kubernetes control-plane fields that the service explicitly intended to manage centrally. Depending on cluster RBAC and deployment defaults, this can let a tenant choose an unintended namespace, pod image, image pull secret, service account, or privileged S3 FUSE mount path, potentially bypassing sandbox hardening and pod-identity/S3 access boundaries. Centralized validation should confirm the exact cluster permissions and which direct-write paths are reachable in production.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the isolation boundary in the sandbox provider or network policy itself, not only with command text scanning; add provider-specific tests that prove blocked filesystem, option, privilege, and egress cases fail closed.

Tests:
- Add provider-level isolation tests for blocked absolute paths, shell expansion, privileged options, and private-network egress.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-13"></a>

### [13] CLI browser bridge redirects freshly minted login codes to any localhost callback

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live WorkOS/Convex browser reproduction was attempted because the required authenticated service setup was unavailable.; Attack requires an attacker-controlled local listener or equivalent localhost capture path and user/admin browser navigation.. |
| Category | Open redirect / callback binding |
| CWE | CWE-601 |
| Affected lines | apps/dashboard/app/cli-auth/start/route.ts:12-22, apps/dashboard/app/cli-auth/start/route.ts:29-36, apps/dashboard/app/cli-auth/start/route.ts:71-76, packages/convex/cliAuth.ts:60-100, packages/convex/cliAuthHttp.ts:8-23, packages/convex/cliAuth.ts:104-157 |

#### Summary

CLI browser bridge redirects freshly minted login codes to any localhost callback. A malicious local listener could capture the code and exchange it for a long-lived CLI token for the victim active organization, enabling account API and deploy operations available to that CLI token.

#### Root Cause

The violated invariant is that `Open redirect / callback binding` controls must be enforced at the server-side boundary. The implementation lets A signed-in WorkOS browser session starts the CLI auth bridge with attacker-chosen callback and state query parameters. reach The route mints a CLI login code and redirects the browser to the supplied localhost callback; the public exchange endpoint later exchanges that code for CLI credentials. because The bridge requires WorkOS sign-in and createLoginCode requires an admin org member; the callback is limited to http://localhost or http://127.0.0.1 and the code is one-time with a 5 minute TTL..

**Browser Bridge Entry** — `apps/dashboard/app/cli-auth/start/route.ts:12-21`

This `browser bridge entry` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function GET(request: NextRequest): Promise<Response> {
    try {
        const auth = await withAuth({ ensureSignedIn: true });
        const callback = request.nextUrl.searchParams.get("callback");
        const state = request.nextUrl.searchParams.get("state");
        if (!callback || !state) {
            return text("callback and state are required", 400);
        }
        if (!isLocalCallback(callback)) {
            return text("callback must be a localhost URL", 400);
```

**Code Creation And Redirect** — `apps/dashboard/app/cli-auth/start/route.ts:29-36`

This `code creation and redirect` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const client = new ConvexHttpClient(convexUrl);
        client.setAuth(auth.accessToken);
        const { code } = await createLoginCodeWithRetry(client);
        const target = new URL(callback);
        target.searchParams.set("code", code);
        target.searchParams.set("state", state);

        return NextResponse.redirect(target);
```

**Localhost-Only Callback Control** — `apps/dashboard/app/cli-auth/start/route.ts:71-76`

This `localhost-only callback control` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function isLocalCallback(value: string): boolean {
    try {
        const url = new URL(value);

        return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
    } catch {
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Browser Bridge Entry** — `apps/dashboard/app/cli-auth/start/route.ts:12-21`

This `browser bridge entry` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function GET(request: NextRequest): Promise<Response> {
    try {
        const auth = await withAuth({ ensureSignedIn: true });
        const callback = request.nextUrl.searchParams.get("callback");
        const state = request.nextUrl.searchParams.get("state");
        if (!callback || !state) {
            return text("callback and state are required", 400);
        }
        if (!isLocalCallback(callback)) {
            return text("callback must be a localhost URL", 400);
```

**Code Creation And Redirect** — `apps/dashboard/app/cli-auth/start/route.ts:29-36`

This `code creation and redirect` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const client = new ConvexHttpClient(convexUrl);
        client.setAuth(auth.accessToken);
        const { code } = await createLoginCodeWithRetry(client);
        const target = new URL(callback);
        target.searchParams.set("code", code);
        target.searchParams.set("state", state);

        return NextResponse.redirect(target);
```

**Localhost-Only Callback Control** — `apps/dashboard/app/cli-auth/start/route.ts:71-76`

This `localhost-only callback control` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function isLocalCallback(value: string): boolean {
    try {
        const url = new URL(value);

        return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
    } catch {
```

#### Dataflow

A signed-in WorkOS browser session starts the CLI auth bridge with attacker-chosen callback and state query parameters. -\> The bridge requires WorkOS sign-in and createLoginCode requires an admin org member; the callback is limited to http://localhost or http://127.0.0.1 and the code is one-time with a 5 minute TTL. -\> The route mints a CLI login code and redirects the browser to the supplied localhost callback; the public exchange endpoint later exchanges that code for CLI credentials.

- **Source:** A signed-in WorkOS browser session starts the CLI auth bridge with attacker-chosen callback and state query parameters.

- **Sink:** The route mints a CLI login code and redirects the browser to the supplied localhost callback; the public exchange endpoint later exchanges that code for CLI credentials.

- **Outcome:** A malicious local listener could capture the code and exchange it for a long-lived CLI token for the victim active organization, enabling account API and deploy operations available to that CLI token.

**Browser Bridge Entry** — `apps/dashboard/app/cli-auth/start/route.ts:12-21`

This `browser bridge entry` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function GET(request: NextRequest): Promise<Response> {
    try {
        const auth = await withAuth({ ensureSignedIn: true });
        const callback = request.nextUrl.searchParams.get("callback");
        const state = request.nextUrl.searchParams.get("state");
        if (!callback || !state) {
            return text("callback and state are required", 400);
        }
        if (!isLocalCallback(callback)) {
            return text("callback must be a localhost URL", 400);
```

**Code Creation And Redirect** — `apps/dashboard/app/cli-auth/start/route.ts:29-36`

This `code creation and redirect` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const client = new ConvexHttpClient(convexUrl);
        client.setAuth(auth.accessToken);
        const { code } = await createLoginCodeWithRetry(client);
        const target = new URL(callback);
        target.searchParams.set("code", code);
        target.searchParams.set("state", state);

        return NextResponse.redirect(target);
```

**Localhost-Only Callback Control** — `apps/dashboard/app/cli-auth/start/route.ts:71-76`

This `localhost-only callback control` location supports `BROODS-DS-028` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function isLocalCallback(value: string): boolean {
    try {
        const url = new URL(value);

        return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
    } catch {
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A signed-in WorkOS browser session starts the CLI auth bridge with attacker-chosen callback and state query parameters.

- **Outcome:** A malicious local listener could capture the code and exchange it for a long-lived CLI token for the victim active organization, enabling account API and deploy operations available to that CLI token.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `medium`. A malicious local listener could capture the code and exchange it for a long-lived CLI token for the victim active organization, enabling account API and deploy operations available to that CLI token.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Bind CLI login codes to an expected callback origin and state value; reject arbitrary localhost redirect targets unless they match the initiated listener.

Tests:
- Add a regression test for the vulnerable source/control/sink path.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-14"></a>

### [14] Environment runtime keys can invoke public agents outside their project or environment scope

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | high |
| Confidence rationale | Confidence is based on static source/control/sink validation; runtime reproduction not attempted because exercising the Lambda Function URL, Convex storage, deployment keys, and agent execution path requires unavailable service setup with proof gaps: No live Convex/Lambda/runtime-key reproduction was performed.; Impact depends on attacker knowing or obtaining a target public agentId in the same account.. |
| Category | Authorization bypass / IDOR |
| CWE | CWE-639, CWE-862 |
| Affected lines | apps/core/functions/harness-processing/integrations.ts:408-424, apps/core/functions/harness-processing/integrations.ts:822-881, apps/core/functions/harness-processing/integrations.ts:791-819, apps/core/functions/harness-processing/handler.ts:349-384, apps/core/functions/harness-processing/handler.ts:402-433, apps/gateway/src/index.ts:249-331, packages/convex/agents.ts:28-40, packages/convex/agentDeployments.ts:394-439, packages/convex/schema.ts:102-108, packages/convex/agentDeployments.ts:1-8, packages/convex/agentDeployments.ts:363-390, apps/core/functions/harness-processing/integrations.ts:403-418, apps/core/functions/harness-processing/integrations.ts:813-820, apps/core/functions/harness-processing/integrations.ts:822-850, apps/core/functions/harness-processing/integrations.ts:870-874, packages/convex/agentDeployments.ts:394-438, apps/core/functions/_shared/auth.ts:20-27, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/harness-processing/integrations.ts:403-424, apps/core/functions/harness-processing/integrations.ts:813-819, apps/core/functions/harness-processing/integrations.ts:822-873, packages/convex/agentDeployments.ts:394-438, packages/broods/src/client.ts:377-389, packages/convex/agentDeployments.ts:1-8, apps/core/functions/_shared/auth.ts:16-28, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/harness-processing/integrations.ts:403-414, apps/core/functions/harness-processing/integrations.ts:813-819, apps/core/functions/harness-processing/integrations.ts:822-850, packages/convex/agents.ts:26-40, packages/convex/agentConfig.ts:110-116, packages/convex/model/agentSync.ts:52-84, apps/core/functions/harness-processing/integrations.ts:870-874, packages/convex/agentDeployments.ts:394-438, apps/core/functions/_shared/auth.ts:16-28, apps/core/functions/harness-processing/integrations.ts:403-444, apps/core/functions/harness-processing/integrations.ts:845-873, packages/convex/agents.ts:26-41, packages/convex/schema.ts:102-125 |

#### Summary

Environment runtime keys can invoke public agents outside their project or environment scope. A holder of one environment runtime key can run any active public agent in the same account, including agents belonging to another project/environment, and can cause that agent to use its configured model credentials, tools, workspaces, sandboxes, hooks, and billing context.

#### Root Cause

The violated invariant is that `Authorization bypass / IDOR` controls must be enforced at the server-side boundary. The implementation lets Attacker with a valid fp_agent runtime API key for any active deployment in an account controls the direct request body, including agentId, eventId, conversationKey, events, and optional connectionId. reach handleDirectRequest/handleAsyncRequest executes the selected runtime agent config and can stream or persist the result. because deploymentMatchesPath ties the token to the URL path, and publicAccess gates the selected agent, but no agent-to-deployment or agent-to-environment comparison is performed before execution..

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:813-819`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function deploymentMatchesPath(
  auth: Extract<AuthContext, { kind: "deployment" }>,
  endpoint: PublicEndpointPath,
): boolean {
  return auth.endpointId === endpoint.endpointId &&
    (endpoint.projectSlug === undefined || auth.projectSlug === endpoint.projectSlug) &&
    (endpoint.environmentSlug === undefined || auth.environmentSlug === endpoint.environmentSlug);
```

**Closest Control** — `apps/core/functions/harness-processing/integrations.ts:822-831`

This `closest_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function parseDirectPayload(
  bodyText: string,
  headers: Record<string, string>,
  account: AccountRecord,
  agentLoader: (accountId: string, agentId: string) => Promise<AgentRecord | null>,
): Promise<DirectInboundEvent> {
  let parsed: unknown;

  try {
    parsed = JSON.parse(bodyText);
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation; runtime reproduction not attempted because exercising the Lambda Function URL, Convex storage, deployment keys, and agent execution path requires unavailable service setup

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:813-819`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function deploymentMatchesPath(
  auth: Extract<AuthContext, { kind: "deployment" }>,
  endpoint: PublicEndpointPath,
): boolean {
  return auth.endpointId === endpoint.endpointId &&
    (endpoint.projectSlug === undefined || auth.projectSlug === endpoint.projectSlug) &&
    (endpoint.environmentSlug === undefined || auth.environmentSlug === endpoint.environmentSlug);
```

**Closest Control** — `apps/core/functions/harness-processing/integrations.ts:822-831`

This `closest_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function parseDirectPayload(
  bodyText: string,
  headers: Record<string, string>,
  account: AccountRecord,
  agentLoader: (accountId: string, agentId: string) => Promise<AgentRecord | null>,
): Promise<DirectInboundEvent> {
  let parsed: unknown;

  try {
    parsed = JSON.parse(bodyText);
```

#### Dataflow

Attacker with a valid fp_agent runtime API key for any active deployment in an account controls the direct request body, including agentId, eventId, conversationKey, events, and optional connectionId. -\> deploymentMatchesPath ties the token to the URL path, and publicAccess gates the selected agent, but no agent-to-deployment or agent-to-environment comparison is performed before execution. -\> handleDirectRequest/handleAsyncRequest executes the selected runtime agent config and can stream or persist the result.

- **Source:** Attacker with a valid fp_agent runtime API key for any active deployment in an account controls the direct request body, including agentId, eventId, conversationKey, events, and optional connectionId.

- **Sink:** handleDirectRequest/handleAsyncRequest executes the selected runtime agent config and can stream or persist the result.

- **Outcome:** A holder of one environment runtime key can run any active public agent in the same account, including agents belonging to another project/environment, and can cause that agent to use its configured model credentials, tools, workspaces, sandboxes, hooks, and billing context.

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Root Control** — `apps/core/functions/harness-processing/integrations.ts:813-819`

This `root_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function deploymentMatchesPath(
  auth: Extract<AuthContext, { kind: "deployment" }>,
  endpoint: PublicEndpointPath,
): boolean {
  return auth.endpointId === endpoint.endpointId &&
    (endpoint.projectSlug === undefined || auth.projectSlug === endpoint.projectSlug) &&
    (endpoint.environmentSlug === undefined || auth.environmentSlug === endpoint.environmentSlug);
```

**Closest Control** — `apps/core/functions/harness-processing/integrations.ts:822-831`

This `closest_control` location supports `BROODS-DS-004` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function parseDirectPayload(
  bodyText: string,
  headers: Record<string, string>,
  account: AccountRecord,
  agentLoader: (accountId: string, agentId: string) => Promise<AgentRecord | null>,
): Promise<DirectInboundEvent> {
  let parsed: unknown;

  try {
    parsed = JSON.parse(bodyText);
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Attacker with a valid fp_agent runtime API key for any active deployment in an account controls the direct request body, including agentId, eventId, conversationKey, events, and optional connectionId.

- **Outcome:** A holder of one environment runtime key can run any active public agent in the same account, including agents belonging to another project/environment, and can cause that agent to use its configured model credentials, tools, workspaces, sandboxes, hooks, and billing context.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `medium`. A holder of one environment runtime key can run any active public agent in the same account, including agents belonging to another project/environment, and can cause that agent to use its configured model credentials, tools, workspaces, sandboxes, hooks, and billing context.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-15"></a>

### [15] GitHub skill imports extract archives before enforcing bundle size limits

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: exact Lambda memory, /tmp, timeout, concurrency, and codeload production limits; whether impact is tenant-local or broader account-management availability pressure. |
| Category | Unsafe archive import resource consumption |
| CWE | CWE-400 |
| Affected lines | apps/core/functions/account-manage/handler.ts:144-151, apps/core/functions/account-manage/skills.ts:180-187, apps/core/functions/account-manage/skills.ts:192-203, apps/core/functions/_shared/skills.ts:78-103, apps/core/functions/_shared/skills.ts:116-150, apps/core/functions/account-manage/skills.ts:180-203, apps/core/functions/_shared/skills.ts:116-149, apps/core/functions/_shared/skills.ts:78-104, apps/core/functions/_shared/skills.ts:185-201, apps/core/functions/account-manage/handler.ts:144-151, apps/core/functions/account-manage/skills.ts:180-203, apps/core/functions/_shared/skills.ts:116-149, apps/core/functions/_shared/skills.ts:78-103, apps/core/tests/account-manage-skills.test.ts:785-815, apps/core/functions/account-manage/handler.ts:144-151, apps/core/functions/account-manage/handler.ts:718-755, apps/core/functions/account-manage/skills.ts:127-140, apps/core/functions/_shared/skills.ts:116-149, apps/core/functions/account-manage/skills.ts:180-203, apps/core/functions/_shared/skills.ts:78-103, apps/core/functions/account-manage/skills.ts:209-228 |

#### Summary

GitHub skill imports extract archives before enforcing bundle size limits. A malicious or compromised account can repeatedly import an oversized GitHub skill archive to consume account-management Lambda memory, ephemeral disk, or CPU. That can deny account-management operations for the tenant and may create broader regional throttling or cost pressure depending on concurrency.

#### Root Cause

The violated invariant is that `Unsafe archive import resource consumption` controls must be enforced at the server-side boundary. The implementation lets An authenticated account operator or holder of the account-scoped service token supplies a GitHub skill URL through the account-management skill import route. reach Remote archive bytes are fully materialized and extracted before validation, so the post-extract bundle limits do not protect Lambda memory, /tmp storage, or archive extraction CPU from oversized or high-ratio archives. because \['Route requires account auth or the account-scoped service token; deployment runtime keys cannot mutate skills.', 'GitHub URL parsing rejects non-GitHub URLs and path traversal-like URL strings.', 'Bundle validation enforces 30 MB total and 5 MB per file after extraction and recursive file read.'\].

**Closest Control** — `apps/core/functions/_shared/skills.ts:78-87`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function validateSkillBundle(input: SkillBundleFile[]): ValidatedSkillBundle {
  const files = input.map((file) => ({ ...file, path: normalizeBundlePath(file.path) }));
  const seen = new Set<string>();
  let totalBytes = 0;
  for (const file of files) {
    if (seen.has(file.path)) {
      throw new Error(`Duplicate skill file path: ${file.path}`);
    }
    seen.add(file.path);
    totalBytes += file.bytes.byteLength;
```

**Closest Control Url Scope** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control_url_scope` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

**Closest Control** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Closest Control** — `apps/core/functions/_shared/skills.ts:78-87`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function validateSkillBundle(input: SkillBundleFile[]): ValidatedSkillBundle {
  const files = input.map((file) => ({ ...file, path: normalizeBundlePath(file.path) }));
  const seen = new Set<string>();
  let totalBytes = 0;
  for (const file of files) {
    if (seen.has(file.path)) {
      throw new Error(`Duplicate skill file path: ${file.path}`);
    }
    seen.add(file.path);
    totalBytes += file.bytes.byteLength;
```

**Closest Control Url Scope** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control_url_scope` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

**Closest Control** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

#### Dataflow

An authenticated account operator or holder of the account-scoped service token supplies a GitHub skill URL through the account-management skill import route. -\> \['Route requires account auth or the account-scoped service token; deployment runtime keys cannot mutate skills.', 'GitHub URL parsing rejects non-GitHub URLs and path traversal-like URL strings.', 'Bundle validation enforces 30 MB total and 5 MB per file after extraction and recursive file read.'\] -\> Remote archive bytes are fully materialized and extracted before validation, so the post-extract bundle limits do not protect Lambda memory, /tmp storage, or archive extraction CPU from oversized or high-ratio archives.

- **Source:** An authenticated account operator or holder of the account-scoped service token supplies a GitHub skill URL through the account-management skill import route.

- **Sink:** Remote archive bytes are fully materialized and extracted before validation, so the post-extract bundle limits do not protect Lambda memory, /tmp storage, or archive extraction CPU from oversized or high-ratio archives.

- **Outcome:** A malicious or compromised account can repeatedly import an oversized GitHub skill archive to consume account-management Lambda memory, ephemeral disk, or CPU. That can deny account-management operations for the tenant and may create broader regional throttling or cost pressure depending on concurrency.

**Closest Control** — `apps/core/functions/_shared/skills.ts:78-87`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function validateSkillBundle(input: SkillBundleFile[]): ValidatedSkillBundle {
  const files = input.map((file) => ({ ...file, path: normalizeBundlePath(file.path) }));
  const seen = new Set<string>();
  let totalBytes = 0;
  for (const file of files) {
    if (seen.has(file.path)) {
      throw new Error(`Duplicate skill file path: ${file.path}`);
    }
    seen.add(file.path);
    totalBytes += file.bytes.byteLength;
```

**Closest Control Url Scope** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control_url_scope` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

**Closest Control** — `apps/core/functions/_shared/skills.ts:116-125`

This `closest_control` location supports `BROODS-DS-012` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function parseGitHubSkillUrl(value: unknown): {
  owner: string;
  repo: string;
  ref: string;
  subdir: string;
  archiveUrl: string;
} {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error("url must be a non-empty string");
  }
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An authenticated account operator or holder of the account-scoped service token supplies a GitHub skill URL through the account-management skill import route.

- **Outcome:** A malicious or compromised account can repeatedly import an oversized GitHub skill archive to consume account-management Lambda memory, ephemeral disk, or CPU. That can deny account-management operations for the tenant and may create broader regional throttling or cost pressure depending on concurrency.

#### Severity

**Medium** — Attack-path analysis rated impact `medium` and likelihood `high`. A malicious or compromised account can repeatedly import an oversized GitHub skill archive to consume account-management Lambda memory, ephemeral disk, or CPU. That can deny account-management operations for the tenant and may create broader regional throttling or cost pressure depending on concurrency.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Apply size and member limits before extracting or reading archives; stream entries through a bounded validator and reject archives that exceed configured limits.

Tests:
- Add archive fixtures that exceed size limits before extraction or readback and assert the import fails before materialization.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-16"></a>

### [16] Org members can create, overwrite, or delete environment variables used by agents and sandboxes

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live Convex/dashboard workflow was executed.; Impact depends on which env vars downstream agents/sandboxes consume, but the refresh calls show the intended propagation path.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | apps/dashboard/app/(main)/\[projectId\]/settings/components/EnvironmentsPanel.tsx:38-39, packages/convex/model/ownership/org.ts:16-18, packages/convex/model/ownership/project.ts:9-21, packages/convex/model/ownership/environment.ts:9-20, packages/convex/environmentVariables.ts:86-185, packages/convex/environmentVariables.ts:238-285, packages/convex/schema.ts:283, packages/convex/environmentVariables.ts:1-4, packages/convex/environmentVariables.ts:82-94, packages/convex/environmentVariables.ts:101-103, packages/convex/environmentVariables.ts:116-183, packages/convex/environmentVariables.ts:238-240, packages/convex/environmentVariables.ts:248-253, packages/convex/environmentVariables.ts:254-277, packages/convex/model/ownership/environment.ts:17-20, packages/convex/model/ownership/project.ts:17-38, packages/convex/environmentVariables.ts:86-185, packages/convex/environmentVariables.ts:101-104, packages/convex/environmentVariables.ts:238-279, packages/convex/environmentVariables.ts:248-252, packages/convex/model/ownership/project.ts:9-38, packages/convex/environment.ts:304-314, packages/convex/environmentVariables.ts:1-4, packages/convex/environmentVariables.ts:86-124, packages/convex/environmentVariables.ts:187-235, packages/convex/environmentVariables.ts:238-254, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/environment.ts:9-20 |

#### Summary

Org members can create, overwrite, or delete environment variables used by agents and sandboxes. Integrity loss of runtime secret material and downstream agent/sandbox behavior: a member can replace provider keys, webhook secrets, or tool variables used by agents, or delete them to disable/alter production workloads. This is separate from plaintext disclosure because it is an independent mutation path and sink.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets Public Convex mutations environmentVariables.set and environmentVariables.remove, also reached from the dashboard Environments panel. reach environmentVariables.set encrypts attacker-supplied values, inserts or patches the environmentVariables table, and refreshes agent and sandbox configs; remove deletes the variable and refreshes configs with undefined. because Both mutations rely on getOwnedEnvironment, which accepts any org member through getOwnedProject when no required role is provided..

**Root Control** — `packages/convex/environmentVariables.ts:101-103`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/environmentVariables.ts:248-253`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const variable = await ctx.db.get(variableId);
        if (!variable) throw new Error("Variable not found.");

        const environment = await getOwnedEnvironment(ctx, user.id, variable.environmentId);
        if (!environment) throw new Error("Variable not found.");

```

**Closest Control** — `packages/convex/model/ownership/environment.ts:17-20`

This `closest_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await getOwnedProject(ctx, authId, environment.projectId);
    if (!project) return null;

    return environment;
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Root Control** — `packages/convex/environmentVariables.ts:101-103`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/environmentVariables.ts:248-253`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const variable = await ctx.db.get(variableId);
        if (!variable) throw new Error("Variable not found.");

        const environment = await getOwnedEnvironment(ctx, user.id, variable.environmentId);
        if (!environment) throw new Error("Variable not found.");

```

**Closest Control** — `packages/convex/model/ownership/environment.ts:17-20`

This `closest_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await getOwnedProject(ctx, authId, environment.projectId);
    if (!project) return null;

    return environment;
```

#### Dataflow

Public Convex mutations environmentVariables.set and environmentVariables.remove, also reached from the dashboard Environments panel. -\> Both mutations rely on getOwnedEnvironment, which accepts any org member through getOwnedProject when no required role is provided. -\> environmentVariables.set encrypts attacker-supplied values, inserts or patches the environmentVariables table, and refreshes agent and sandbox configs; remove deletes the variable and refreshes configs with undefined.

- **Source:** Public Convex mutations environmentVariables.set and environmentVariables.remove, also reached from the dashboard Environments panel.

- **Sink:** environmentVariables.set encrypts attacker-supplied values, inserts or patches the environmentVariables table, and refreshes agent and sandbox configs; remove deletes the variable and refreshes configs with undefined.

- **Outcome:** Integrity loss of runtime secret material and downstream agent/sandbox behavior: a member can replace provider keys, webhook secrets, or tool variables used by agents, or delete them to disable/alter production workloads. This is separate from plaintext disclosure because it is an independent mutation path and sink.

**Root Control** — `packages/convex/environmentVariables.ts:101-103`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const environment = await getOwnedEnvironment(ctx, user.id, environmentId);
        if (!environment || environment.projectId !== projectId) {
            throw new Error("Environment not found.");
```

**Root Control** — `packages/convex/environmentVariables.ts:248-253`

This `root_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const variable = await ctx.db.get(variableId);
        if (!variable) throw new Error("Variable not found.");

        const environment = await getOwnedEnvironment(ctx, user.id, variable.environmentId);
        if (!environment) throw new Error("Variable not found.");

```

**Closest Control** — `packages/convex/model/ownership/environment.ts:17-20`

This `closest_control` location supports `BROODS-DS-002` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const project = await getOwnedProject(ctx, authId, environment.projectId);
    if (!project) return null;

    return environment;
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Public Convex mutations environmentVariables.set and environmentVariables.remove, also reached from the dashboard Environments panel.

- **Outcome:** Integrity loss of runtime secret material and downstream agent/sandbox behavior: a member can replace provider keys, webhook secrets, or tool variables used by agents, or delete them to disable/alter production workloads. This is separate from plaintext disclosure because it is an independent mutation path and sink.

#### Severity

**Medium** — Attack-path analysis rated impact `medium` and likelihood `high`. Integrity loss of runtime secret material and downstream agent/sandbox behavior: a member can replace provider keys, webhook secrets, or tool variables used by agents, or delete them to disable/alter production workloads. This is separate from plaintext disclosure because it is an independent mutation path and sink.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-17"></a>

### [17] Runtime API keys are placed in WebSocket URL query strings

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static source/control/sink validation; runtime reproduction not necessary because URL construction and gateway token acceptance are deterministic in source with proof gaps: No production gateway/reverse-proxy/browser telemetry logs were inspected to prove an actual token disclosure event.; Impact depends on request URL logging, telemetry capture, copied URLs, or similar exposure.. |
| Category | Credential exposure in URL |
| CWE | CWE-598 |
| Affected lines | packages/broods/src/websocket.ts:234-243, packages/broods/src/observability-client.ts:28-35, apps/dashboard/app/hooks/useAgentChat.ts:164-170, apps/dashboard/app/hooks/useObservabilityStream.ts:143-149, apps/gateway/src/index.ts:122-141, apps/gateway/src/index.ts:162-170, apps/gateway/src/index.ts:300-314, apps/gateway/src/index.ts:122-150, apps/gateway/src/index.ts:162-178, apps/gateway/src/index.ts:308-315, apps/gateway/src/index.ts:535-562, packages/broods/src/websocket.ts:78-89, packages/broods/src/websocket.ts:234-243, packages/broods/src/observability-client.ts:32-35, apps/dashboard/app/hooks/useObservabilityStream.ts:144-149, apps/dashboard/app/hooks/useAgentChat.ts:163-169, apps/gateway/src/index.ts:116-170, apps/gateway/src/index.ts:535-560, packages/broods/src/websocket.ts:239-243, packages/broods/src/observability-client.ts:32-35, apps/dashboard/app/hooks/useObservabilityStream.ts:145-149, apps/dashboard/app/hooks/useAgentChat.ts:163-169, apps/gateway/src/index.ts:122, apps/gateway/src/index.ts:162, packages/broods/src/observability-client.ts:94-170, apps/dashboard/app/hooks/useObservabilityStream.ts:144-149, apps/dashboard/app/hooks/useAgentChat.ts:165-169, apps/dashboard/app/hooks/useAgentChat.ts:85-90, apps/gateway/src/index.ts:122-149, apps/gateway/src/index.ts:162-177, apps/gateway/src/index.ts:535-555, apps/core/functions/_shared/auth.ts:60-71, apps/dashboard/app/hooks/useAgentChat.ts:163-169, apps/dashboard/app/hooks/useObservabilityStream.ts:144-149, packages/broods/src/websocket.ts:234-243, packages/broods/src/observability-client.ts:32-35, apps/gateway/src/index.ts:122-133, apps/gateway/src/index.ts:162-167, apps/gateway/src/index.ts:545-548 |

#### Summary

Runtime API keys are placed in WebSocket URL query strings. Anyone with access to logged WebSocket URLs can replay the runtime key to invoke scoped deployed agents or subscribe to scoped observability data until the key is rotated/revoked.

#### Root Cause

The violated invariant is that `Credential exposure in URL` controls must be enforced at the server-side boundary. The implementation lets Browser dashboard hooks and the published SDK construct WebSocket URLs containing the long-lived runtime key in the URL query string. reach The full URL, including query string, is present in HTTP/WebSocket request lines and commonly appears in reverse-proxy, gateway, access, browser-debug, and telemetry logs. because The gateway accepts either Authorization or `token` query parameter, but browser clients use the query parameter path..

**Closest Control** — `apps/gateway/src/index.ts:535-544`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Validate the bearer token against each configured core. The matched upstream
// is retained for stage-correct agent execution while one public gateway serves
// both dev and production.
export async function resolveObservabilityScope(
  token: string,
  coreBaseUrls: string[],
  fetchImpl: FetchLike = fetch,
): Promise<ResolvedObservabilityScope | null> {
  for (const coreBaseUrl of coreBaseUrls) {
    try {
```

**Closest Control** — `apps/gateway/src/index.ts:122-131`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }
```

**Closest Control** — `apps/gateway/src/index.ts:162-167`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation; runtime reproduction not necessary because URL construction and gateway token acceptance are deterministic in source

**Closest Control** — `apps/gateway/src/index.ts:535-544`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Validate the bearer token against each configured core. The matched upstream
// is retained for stage-correct agent execution while one public gateway serves
// both dev and production.
export async function resolveObservabilityScope(
  token: string,
  coreBaseUrls: string[],
  fetchImpl: FetchLike = fetch,
): Promise<ResolvedObservabilityScope | null> {
  for (const coreBaseUrl of coreBaseUrls) {
    try {
```

**Closest Control** — `apps/gateway/src/index.ts:122-131`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }
```

**Closest Control** — `apps/gateway/src/index.ts:162-167`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
```

#### Dataflow

Browser dashboard hooks and the published SDK construct WebSocket URLs containing the long-lived runtime key in the URL query string. -\> The gateway accepts either Authorization or `token` query parameter, but browser clients use the query parameter path. -\> The full URL, including query string, is present in HTTP/WebSocket request lines and commonly appears in reverse-proxy, gateway, access, browser-debug, and telemetry logs.

- **Source:** Browser dashboard hooks and the published SDK construct WebSocket URLs containing the long-lived runtime key in the URL query string.

- **Sink:** The full URL, including query string, is present in HTTP/WebSocket request lines and commonly appears in reverse-proxy, gateway, access, browser-debug, and telemetry logs.

- **Outcome:** Anyone with access to logged WebSocket URLs can replay the runtime key to invoke scoped deployed agents or subscribe to scoped observability data until the key is rotated/revoked.

**Closest Control** — `apps/gateway/src/index.ts:535-544`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Validate the bearer token against each configured core. The matched upstream
// is retained for stage-correct agent execution while one public gateway serves
// both dev and production.
export async function resolveObservabilityScope(
  token: string,
  coreBaseUrls: string[],
  fetchImpl: FetchLike = fetch,
): Promise<ResolvedObservabilityScope | null> {
  for (const coreBaseUrl of coreBaseUrls) {
    try {
```

**Closest Control** — `apps/gateway/src/index.ts:122-131`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }
```

**Closest Control** — `apps/gateway/src/index.ts:162-167`

This `closest_control` location supports `BROODS-DS-021` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const token = bearerToken(request.headers.get("authorization")) ?? url.searchParams.get("token") ?? "";
          if (!token.trim()) {
            return json({ error: "Missing WebSocket token" }, { status: 401 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Browser dashboard hooks and the published SDK construct WebSocket URLs containing the long-lived runtime key in the URL query string.

- **Outcome:** Anyone with access to logged WebSocket URLs can replay the runtime key to invoke scoped deployed agents or subscribe to scoped observability data until the key is rotated/revoked.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `medium`. Anyone with access to logged WebSocket URLs can replay the runtime key to invoke scoped deployed agents or subscribe to scoped observability data until the key is rotated/revoked.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Move runtime credentials out of URL query strings and into authenticated headers or short-lived server-side state; redact tokens from logs, traces, and error reporting.

Tests:
- Add a regression test for the vulnerable source/control/sink path.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-18"></a>

### [18] Kubernetes S3-mounted workspace sandboxes run agent-controlled code in privileged root pods

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: No live Kubernetes pod was created and no container escape/service-account action was attempted.; Final severity depends on production Pod Security admission, node isolation, service-account RBAC, seccomp/AppArmor, and CNI hardening.. |
| Category | Sandbox or workspace isolation bypass |
| CWE | CWE-284 |
| Affected lines | apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:387-415, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:428-430, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-510, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:581-611, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617, apps/core/functions/_shared/storage/sandbox-config.ts:42-68, apps/core/functions/_shared/storage/sandbox-config.ts:333-373, packages/broods/src/manifest.ts:278-334, apps/dashboard/app/components/side-panel/ResourceNodeTabs.tsx:145-154, apps/core/functions/_shared/storage/sandbox-config.ts:93-159, apps/core/functions/_shared/storage/sandbox-config.ts:333-373, packages/broods/src/resources.ts:79-87, apps/docs/docs/workspace/sandbox/index.md:111-116, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:387-415, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:428-430, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:572-611 |

#### Summary

Kubernetes S3-mounted workspace sandboxes run agent-controlled code in privileged root pods. In a shared Kubernetes deployment, untrusted sandbox commands may gain a privileged-container attack surface capable of container escape, node compromise, service-account abuse, or access beyond the intended workspace boundary depending on cluster hardening.

#### Root Cause

The violated invariant is that `Sandbox or workspace isolation bypass` controls must be enforced at the server-side boundary. The implementation lets A malicious tenant, or an external channel/prompt path that can cause an agent to invoke workspace shell tooling, can supply code executed through SandboxRunRequest.code when the account uses the Kubernetes sandbox provider with options.mountAwsS3Buckets set true. reach The same Kubernetes pod that executes untrusted agent/user code is created as privileged and uid 0 when S3 workspace mounting is enabled. because The executor creates an egress-only NetworkPolicy and uses a managed workspace service account/S3 prefix. Tool permission modes may gate some invocations. These controls do not prevent privileged container host or cluster boundary abuse after code execution begins..

**Closest Control Network Policy** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `closest_control_network_policy` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Sink Execute Untrusted Code** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-131`

This `sink_execute_untrusted_code` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    const startedAt = Date.now();
    return this.#withSandbox(request, async (pod) => {
      const podKey = `${pod.metadata?.namespace ?? ""}/${pod.metadata?.name ?? ""}`;
      const previous = podCpuLocks.get(podKey) ?? Promise.resolve();
      let release!: () => void;
      const current = new Promise<void>((resolve) => { release = resolve; });
      const queued = previous.then(() => current);
      podCpuLocks.set(podKey, queued);
      await previous;
```

**Shell Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617`

This `shell_sink` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  #wrapShell(request: { workspaceRoot?: string; namespace?: string }, shell: string): string[] {
    const workdir = shellQuote(requiredWorkspacePath(request, "/mnt/workspaces"));
    return ["bash", "-lc", `cd ${workdir}; ${shell}`];
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Closest Control Network Policy** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `closest_control_network_policy` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Sink Execute Untrusted Code** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-131`

This `sink_execute_untrusted_code` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    const startedAt = Date.now();
    return this.#withSandbox(request, async (pod) => {
      const podKey = `${pod.metadata?.namespace ?? ""}/${pod.metadata?.name ?? ""}`;
      const previous = podCpuLocks.get(podKey) ?? Promise.resolve();
      let release!: () => void;
      const current = new Promise<void>((resolve) => { release = resolve; });
      const queued = previous.then(() => current);
      podCpuLocks.set(podKey, queued);
      await previous;
```

**Shell Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617`

This `shell_sink` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  #wrapShell(request: { workspaceRoot?: string; namespace?: string }, shell: string): string[] {
    const workdir = shellQuote(requiredWorkspacePath(request, "/mnt/workspaces"));
    return ["bash", "-lc", `cd ${workdir}; ${shell}`];
```

#### Dataflow

A malicious tenant, or an external channel/prompt path that can cause an agent to invoke workspace shell tooling, can supply code executed through SandboxRunRequest.code when the account uses the Kubernetes sandbox provider with options.mountAwsS3Buckets set true. -\> The executor creates an egress-only NetworkPolicy and uses a managed workspace service account/S3 prefix. Tool permission modes may gate some invocations. These controls do not prevent privileged container host or cluster boundary abuse after code execution begins. -\> The same Kubernetes pod that executes untrusted agent/user code is created as privileged and uid 0 when S3 workspace mounting is enabled.

- **Source:** A malicious tenant, or an external channel/prompt path that can cause an agent to invoke workspace shell tooling, can supply code executed through SandboxRunRequest.code when the account uses the Kubernetes sandbox provider with options.mountAwsS3Buckets set true.

- **Sink:** The same Kubernetes pod that executes untrusted agent/user code is created as privileged and uid 0 when S3 workspace mounting is enabled.

- **Outcome:** In a shared Kubernetes deployment, untrusted sandbox commands may gain a privileged-container attack surface capable of container escape, node compromise, service-account abuse, or access beyond the intended workspace boundary depending on cluster hardening.

**Closest Control Network Policy** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `closest_control_network_policy` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Sink Execute Untrusted Code** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-131`

This `sink_execute_untrusted_code` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    const startedAt = Date.now();
    return this.#withSandbox(request, async (pod) => {
      const podKey = `${pod.metadata?.namespace ?? ""}/${pod.metadata?.name ?? ""}`;
      const previous = podCpuLocks.get(podKey) ?? Promise.resolve();
      let release!: () => void;
      const current = new Promise<void>((resolve) => { release = resolve; });
      const queued = previous.then(() => current);
      podCpuLocks.set(podKey, queued);
      await previous;
```

**Shell Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617`

This `shell_sink` location supports `BROODS-DS-011` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  #wrapShell(request: { workspaceRoot?: string; namespace?: string }, shell: string): string[] {
    const workdir = shellQuote(requiredWorkspacePath(request, "/mnt/workspaces"));
    return ["bash", "-lc", `cd ${workdir}; ${shell}`];
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** A malicious tenant, or an external channel/prompt path that can cause an agent to invoke workspace shell tooling, can supply code executed through SandboxRunRequest.code when the account uses the Kubernetes sandbox provider with options.mountAwsS3Buckets set true.

- **Outcome:** In a shared Kubernetes deployment, untrusted sandbox commands may gain a privileged-container attack surface capable of container escape, node compromise, service-account abuse, or access beyond the intended workspace boundary depending on cluster hardening.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `medium`. In a shared Kubernetes deployment, untrusted sandbox commands may gain a privileged-container attack surface capable of container escape, node compromise, service-account abuse, or access beyond the intended workspace boundary depending on cluster hardening.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the isolation boundary in the sandbox provider or network policy itself, not only with command text scanning; add provider-specific tests that prove blocked filesystem, option, privilege, and egress cases fail closed.

Tests:
- Add provider-level isolation tests for blocked absolute paths, shell expansion, privileged options, and private-network egress.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-19"></a>

### [19] Shared service token can act on arbitrary X-Account-Id scopes

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live request was sent because SERVICE_AUTH_SECRET and deployed account-manage infrastructure were unavailable.; The static pass did not prove a separate live secret leak, SSRF-to-header primitive, or compromised-service path; it validated the unbound account-selection behavior and blast-radius precondition.. |
| Category | Authorization bypass / object scope |
| CWE | CWE-862 |
| Affected lines | apps/core/functions/_shared/auth.ts:48-58, apps/core/functions/account-manage/handler.ts:144-171, apps/core/functions/account-manage/handler.ts:154-159, packages/convex/workspaceFilesPublic.ts:190-204, packages/convex/cliHttp.ts:726-740, apps/docs/docs/architecture.md:121 |

#### Summary

Shared service token can act on arbitrary X-Account-Id scopes. If the shared service secret is exposed to a less-trusted service, SSRF primitive, log leak, or compromised dashboard backend path, the holder can pivot across accounts by changing X-Account-Id and then mutate account tools/skills/crons or list/upload/download/delete mounted workspace files for that account.

#### Root Cause

The violated invariant is that `Authorization bypass / object scope` controls must be enforced at the server-side boundary. The implementation lets Any caller that obtains or is intentionally provisioned with the shared SERVICE_AUTH_SECRET/BROODS_SERVICE_AUTH_SECRET and can send HTTP requests to account-manage. reach Account-manage routes with allowServiceToken permit skills, tools, crons, and workspace file APIs to use the selected accountId. Convex server code demonstrates this model by setting Authorization: Bearer \<service secret\> plus X-Account-Id from runtime workspace/account state. because resolveBearerAuth treats SERVICE_AUTH_SECRET as a global bearer credential and derives account scope solely from caller-supplied X-Account-Id. Endpoints that allow service tokens then perform account-scoped mutations or workspace-file operations under that selected account..

**Root Auth** — `apps/core/functions/_shared/auth.ts:48-57`

This `root_auth` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Service-token branch: used by cherry-coke server-side actions. Must
  // accompany an X-Account-Id header. The token is shared between all
  // SaaS callers; the account scope comes from the header.
  const serviceSecret = optionalEnv("SERVICE_AUTH_SECRET");
  if (serviceSecret && timingSafeStringEqual(token, serviceSecret)) {
    const accountId = headers["x-account-id"] ?? headers["X-Account-Id"];
    if (!accountId) return null;
    const account = await getStorage().accounts.getById(accountId);
    if (!account || account.status !== "active") return null;
    return { kind: "account", account, viaServiceToken: true };
```

**Service Route** — `apps/core/functions/account-manage/handler.ts:144-153`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfSkillCollection = rawPath === "/accounts/me/skills";
        const selfSkillMatch = rawPath.match(/^\/accounts\/me\/skills\/([^/]+)$/);
        if (selfSkillCollection || selfSkillMatch?.[1]) {
            // The Convex CLI sync (`broods dev`) pushes skill manifests with the
            // account-scoped service token. Deployment runtime keys are intentionally
            // excluded: they can run agents, not mutate account skill bundles.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleSkillRoute(method, account.accountId, selfSkillMatch?.[1], event);
        }

```

**Service Route** — `apps/core/functions/account-manage/handler.ts:154-159`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Root Auth** — `apps/core/functions/_shared/auth.ts:48-57`

This `root_auth` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Service-token branch: used by cherry-coke server-side actions. Must
  // accompany an X-Account-Id header. The token is shared between all
  // SaaS callers; the account scope comes from the header.
  const serviceSecret = optionalEnv("SERVICE_AUTH_SECRET");
  if (serviceSecret && timingSafeStringEqual(token, serviceSecret)) {
    const accountId = headers["x-account-id"] ?? headers["X-Account-Id"];
    if (!accountId) return null;
    const account = await getStorage().accounts.getById(accountId);
    if (!account || account.status !== "active") return null;
    return { kind: "account", account, viaServiceToken: true };
```

**Service Route** — `apps/core/functions/account-manage/handler.ts:144-153`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfSkillCollection = rawPath === "/accounts/me/skills";
        const selfSkillMatch = rawPath.match(/^\/accounts\/me\/skills\/([^/]+)$/);
        if (selfSkillCollection || selfSkillMatch?.[1]) {
            // The Convex CLI sync (`broods dev`) pushes skill manifests with the
            // account-scoped service token. Deployment runtime keys are intentionally
            // excluded: they can run agents, not mutate account skill bundles.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleSkillRoute(method, account.accountId, selfSkillMatch?.[1], event);
        }

```

**Service Route** — `apps/core/functions/account-manage/handler.ts:154-159`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

#### Dataflow

Any caller that obtains or is intentionally provisioned with the shared SERVICE_AUTH_SECRET/BROODS_SERVICE_AUTH_SECRET and can send HTTP requests to account-manage. -\> resolveBearerAuth treats SERVICE_AUTH_SECRET as a global bearer credential and derives account scope solely from caller-supplied X-Account-Id. Endpoints that allow service tokens then perform account-scoped mutations or workspace-file operations under that selected account. -\> Account-manage routes with allowServiceToken permit skills, tools, crons, and workspace file APIs to use the selected accountId. Convex server code demonstrates this model by setting Authorization: Bearer \<service secret\> plus X-Account-Id from runtime workspace/account state.

- **Source:** Any caller that obtains or is intentionally provisioned with the shared SERVICE_AUTH_SECRET/BROODS_SERVICE_AUTH_SECRET and can send HTTP requests to account-manage.

- **Sink:** Account-manage routes with allowServiceToken permit skills, tools, crons, and workspace file APIs to use the selected accountId. Convex server code demonstrates this model by setting Authorization: Bearer \<service secret\> plus X-Account-Id from runtime workspace/account state.

- **Outcome:** If the shared service secret is exposed to a less-trusted service, SSRF primitive, log leak, or compromised dashboard backend path, the holder can pivot across accounts by changing X-Account-Id and then mutate account tools/skills/crons or list/upload/download/delete mounted workspace files for that account.

**Root Auth** — `apps/core/functions/_shared/auth.ts:48-57`

This `root_auth` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // Service-token branch: used by cherry-coke server-side actions. Must
  // accompany an X-Account-Id header. The token is shared between all
  // SaaS callers; the account scope comes from the header.
  const serviceSecret = optionalEnv("SERVICE_AUTH_SECRET");
  if (serviceSecret && timingSafeStringEqual(token, serviceSecret)) {
    const accountId = headers["x-account-id"] ?? headers["X-Account-Id"];
    if (!accountId) return null;
    const account = await getStorage().accounts.getById(accountId);
    if (!account || account.status !== "active") return null;
    return { kind: "account", account, viaServiceToken: true };
```

**Service Route** — `apps/core/functions/account-manage/handler.ts:144-153`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfSkillCollection = rawPath === "/accounts/me/skills";
        const selfSkillMatch = rawPath.match(/^\/accounts\/me\/skills\/([^/]+)$/);
        if (selfSkillCollection || selfSkillMatch?.[1]) {
            // The Convex CLI sync (`broods dev`) pushes skill manifests with the
            // account-scoped service token. Deployment runtime keys are intentionally
            // excluded: they can run agents, not mutate account skill bundles.
            const account = requireAccountAuth(auth, { allowServiceToken: true });
            return await handleSkillRoute(method, account.accountId, selfSkillMatch?.[1], event);
        }

```

**Service Route** — `apps/core/functions/account-manage/handler.ts:154-159`

This `service_route` location supports `BROODS-DS-020` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
        const selfCronCollection = rawPath === "/accounts/me/crons";
        const selfCronRunsMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)\/runs$/);
        const selfCronMatch = rawPath.match(/^\/accounts\/me\/crons\/([^/]+)$/);
        if (selfCronCollection || selfCronMatch?.[1] || selfCronRunsMatch?.[1]) {
            const account = requireAccountAuth(auth, { allowServiceToken: true, allowDeployment: true });
            return await handleCronRoute(method, account.accountId, selfCronMatch?.[1] ?? selfCronRunsMatch?.[1], event, {
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `high` and likelihood `unknown`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Any caller that obtains or is intentionally provisioned with the shared SERVICE_AUTH_SECRET/BROODS_SERVICE_AUTH_SECRET and can send HTTP requests to account-manage.

- **Outcome:** If the shared service secret is exposed to a less-trusted service, SSRF primitive, log leak, or compromised dashboard backend path, the holder can pivot across accounts by changing X-Account-Id and then mutate account tools/skills/crons or list/upload/download/delete mounted workspace files for that account.

#### Severity

**Medium** — Attack-path analysis rated impact `high` and likelihood `unknown`. If the shared service secret is exposed to a less-trusted service, SSRF primitive, log leak, or compromised dashboard backend path, the holder can pivot across accounts by changing X-Account-Id and then mutate account tools/skills/crons or list/upload/download/delete mounted workspace files for that account.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-20"></a>

### [20] Project members can manage outbound agent webhooks and read webhook signing secrets

| Field | Value |
| --- | --- |
| Severity | medium |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink_trace with proof gaps: No live dashboard/Convex workflow was executed.; Payload sensitivity varies by event type and agent configuration.. |
| Category | Authorization bypass / secret exposure |
| CWE | CWE-862, CWE-200 |
| Affected lines | packages/convex/model/ownership/project.ts:9-38, packages/convex/model/ownership/environment.ts:9-20, packages/convex/webhooks.ts:46-87, packages/convex/webhooks.ts:96-115, packages/convex/webhooks.ts:150-169, packages/convex/webhooks.ts:183-225, apps/core/functions/harness-processing/lifecycle.ts:29-72, apps/core/functions/_shared/webhook.ts:14-28, packages/convex/project.ts:291-335, packages/convex/environment.ts:304-326, packages/convex/webhooks.ts:55-87, packages/convex/model/ownership/project.ts:17-38, packages/convex/model/ownership/environment.ts:9-20, apps/core/functions/_shared/webhook.ts:15-27, apps/core/functions/harness-processing/lifecycle.ts:58-64 |

#### Summary

Project members can manage outbound agent webhooks and read webhook signing secrets. A lower-privileged project member may be able to add or enable an outbound HTTPS webhook to an attacker-controlled public endpoint, receive agent lifecycle events and payload metadata, remove legitimate hooks, or read and reuse existing webhook signing secrets.

#### Root Cause

The violated invariant is that `Authorization bypass / secret exposure` controls must be enforced at the server-side boundary. The implementation lets An authenticated org/project member who is not necessarily an admin can call dashboard Convex queries/mutations for webhook listing and mutation against a project they belong to. reach Webhook management and secret disclosure use membership-level ownership helpers instead of the admin/owner role checks used by adjacent project and environment management operations. because \['Caller must be authenticated with WorkOS/AuthKit and belong to the owning project/org.', 'Outbound delivery requires public HTTPS and refuses redirects at send time.', 'Nearby project update/delete and environment list operations require admin, indicating a finer role model is available.'\].

**Mutation Sink Add** — `packages/convex/webhooks.ts:150-159`

This `mutation_sink_add` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const addAgentWebhook = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        url: v.string(),
        secret: v.string(),
        events: v.optional(v.array(v.string())),
        enabled: v.optional(v.boolean()),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, url, secret, events, enabled }) => {
```

**Mutation Sink Toggle Remove** — `packages/convex/webhooks.ts:183-192`

This `mutation_sink_toggle_remove` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const setAgentWebhookEnabled = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        index: v.number(),
        enabled: v.boolean(),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, index, enabled }) => {
        const user = await requireUser(ctx);
        await mutateAgentWebhooks(ctx, user.id, agentConfigId, (webhooks) =>
```

**Delivery Sink** — `apps/core/functions/harness-processing/lifecycle.ts:29-38`

This `delivery_sink` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function createAgentLifecycleEmitter(
  session: Pick<Session, "accountId" | "agentId" | "eventId" | "conversationKey">,
  agentConfig: AgentConfig,
): AgentLifecycleEmitter {
  // An agent can register several outbound webhooks; keep only deliverable ones
  // (enabled with both a URL and a signing secret).
  const webhooks = (agentConfig.hooks?.webhooks ?? []).filter(
    (webhook) => webhook?.enabled && webhook.url && webhook.secret,
  );

```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_trace

**Mutation Sink Add** — `packages/convex/webhooks.ts:150-159`

This `mutation_sink_add` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const addAgentWebhook = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        url: v.string(),
        secret: v.string(),
        events: v.optional(v.array(v.string())),
        enabled: v.optional(v.boolean()),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, url, secret, events, enabled }) => {
```

**Mutation Sink Toggle Remove** — `packages/convex/webhooks.ts:183-192`

This `mutation_sink_toggle_remove` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const setAgentWebhookEnabled = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        index: v.number(),
        enabled: v.boolean(),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, index, enabled }) => {
        const user = await requireUser(ctx);
        await mutateAgentWebhooks(ctx, user.id, agentConfigId, (webhooks) =>
```

**Delivery Sink** — `apps/core/functions/harness-processing/lifecycle.ts:29-38`

This `delivery_sink` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function createAgentLifecycleEmitter(
  session: Pick<Session, "accountId" | "agentId" | "eventId" | "conversationKey">,
  agentConfig: AgentConfig,
): AgentLifecycleEmitter {
  // An agent can register several outbound webhooks; keep only deliverable ones
  // (enabled with both a URL and a signing secret).
  const webhooks = (agentConfig.hooks?.webhooks ?? []).filter(
    (webhook) => webhook?.enabled && webhook.url && webhook.secret,
  );

```

#### Dataflow

An authenticated org/project member who is not necessarily an admin can call dashboard Convex queries/mutations for webhook listing and mutation against a project they belong to. -\> \['Caller must be authenticated with WorkOS/AuthKit and belong to the owning project/org.', 'Outbound delivery requires public HTTPS and refuses redirects at send time.', 'Nearby project update/delete and environment list operations require admin, indicating a finer role model is available.'\] -\> Webhook management and secret disclosure use membership-level ownership helpers instead of the admin/owner role checks used by adjacent project and environment management operations.

- **Source:** An authenticated org/project member who is not necessarily an admin can call dashboard Convex queries/mutations for webhook listing and mutation against a project they belong to.

- **Sink:** Webhook management and secret disclosure use membership-level ownership helpers instead of the admin/owner role checks used by adjacent project and environment management operations.

- **Outcome:** A lower-privileged project member may be able to add or enable an outbound HTTPS webhook to an attacker-controlled public endpoint, receive agent lifecycle events and payload metadata, remove legitimate hooks, or read and reuse existing webhook signing secrets.

**Mutation Sink Add** — `packages/convex/webhooks.ts:150-159`

This `mutation_sink_add` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const addAgentWebhook = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        url: v.string(),
        secret: v.string(),
        events: v.optional(v.array(v.string())),
        enabled: v.optional(v.boolean()),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, url, secret, events, enabled }) => {
```

**Mutation Sink Toggle Remove** — `packages/convex/webhooks.ts:183-192`

This `mutation_sink_toggle_remove` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export const setAgentWebhookEnabled = mutation({
    args: {
        agentConfigId: v.id("agentConfigs"),
        index: v.number(),
        enabled: v.boolean(),
    },
    returns: v.null(),
    handler: async (ctx, { agentConfigId, index, enabled }) => {
        const user = await requireUser(ctx);
        await mutateAgentWebhooks(ctx, user.id, agentConfigId, (webhooks) =>
```

**Delivery Sink** — `apps/core/functions/harness-processing/lifecycle.ts:29-38`

This `delivery_sink` location supports `BROODS-DS-013` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function createAgentLifecycleEmitter(
  session: Pick<Session, "accountId" | "agentId" | "eventId" | "conversationKey">,
  agentConfig: AgentConfig,
): AgentLifecycleEmitter {
  // An agent can register several outbound webhooks; keep only deliverable ones
  // (enabled with both a URL and a signing secret).
  const webhooks = (agentConfig.hooks?.webhooks ?? []).filter(
    (webhook) => webhook?.enabled && webhook.url && webhook.secret,
  );

```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `high`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An authenticated org/project member who is not necessarily an admin can call dashboard Convex queries/mutations for webhook listing and mutation against a project they belong to.

- **Outcome:** A lower-privileged project member may be able to add or enable an outbound HTTPS webhook to an attacker-controlled public endpoint, receive agent lifecycle events and payload metadata, remove legitimate hooks, or read and reuse existing webhook signing secrets.

#### Severity

**Medium** — Attack-path analysis rated impact `medium` and likelihood `high`. A lower-privileged project member may be able to add or enable an outbound HTTPS webhook to an attacker-controlled public endpoint, receive agent lifecycle events and payload metadata, remove legitimate hooks, or read and reuse existing webhook signing secrets.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-21"></a>

### [21] Runtime-key direct API conversation namespaces are caller-controlled without caller binding

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static source/control/sink validation; runtime reproduction not attempted because demonstrating cross-caller history reuse requires deployed storage/runtime setup and a product client identity model with proof gaps: Product intent for multi-user public-client deployments is not explicit in the inspected code/docs.; No live two-caller reproduction was executed against DynamoDB conversation storage.. |
| Category | Authorization bypass / IDOR |
| CWE | CWE-639, CWE-862 |
| Affected lines | apps/core/functions/harness-processing/integrations.ts:403-424, apps/core/functions/harness-processing/integrations.ts:841-877, apps/core/functions/_shared/runtime-keys.ts:73-87, apps/core/functions/harness-processing/session.ts:347-357, apps/core/functions/harness-processing/session.ts:532-571, packages/broods/src/client.ts:476-486, apps/docs/docs/sdk.md:67-78, apps/gateway/src/index.ts:250-265, apps/gateway/src/index.ts:367-405, apps/core/functions/_shared/nats.ts:398-413 |

#### Summary

Runtime-key direct API conversation namespaces are caller-controlled without caller binding. A runtime-key holder, or any downstream public client/proxy that can choose conversationKey, can resume or inject into another user-visible conversation if the key is known, predictable, reused, or leaked. That can disclose prior prompts/tool outputs to the model path and can steer subsequent assistant/tool behavior in the victim namespace.

#### Root Cause

The violated invariant is that `Authorization bypass / IDOR` controls must be enforced at the server-side boundary. The implementation lets HTTP/SSE/async/WebSocket direct API request authenticated with a project/environment runtime key for a publicAccess agent; the caller controls eventId, conversationKey, and agentId in the body. reach Conversation history is loaded and persisted under the resolved conversationKey and reused as model context for later turns. because Runtime-key authentication, endpoint path scope check, publicAccess=true gate, reserved-prefix validation, account+agent scoping..

**History Read Sink** — `apps/core/functions/harness-processing/session.ts:347-356`

This `history read sink` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async createTurnContext(ephemeralSystem: SystemModelMessage[] = []): Promise<TurnContextSnapshot> {
    const prepareStartedMs = Date.now();
    await this.ensureResolvedRuntime();
    const entries = await this.loadConversationEntries();
    const activeEntries = projectActiveConversationEntries(entries);
    // Snapshot persisted system context separately from chat messages. The
    // harness passes this through prepareStep so long-running tool loops can
    // refresh system prompt parts without duplicating old system rows.
    const systemContextSnapshot = createSystemContextSnapshot(entries);
    let messages = projectEntriesToMessages(activeEntries);
```

**Public Direct Api Authorization Gate** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `public direct API authorization gate` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Caller-Controlled Conversation Key Parse** — `apps/core/functions/harness-processing/integrations.ts:841-850`

This `caller-controlled conversation key parse` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  if (typeof record.eventId !== "string" || typeof record.conversationKey !== "string") {
    throw new Error("Request body must include eventId and conversationKey");
  }

  if (typeof record.agentId !== "string" || record.agentId.trim().length === 0) {
    throw new Error("Request body must include agentId");
  }
  const agentId = normalizeDirectIdentifier("agentId", record.agentId);
  const agent = await agentLoader(account.accountId, agentId);
  if (!agent || agent.status !== "active") {
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation; runtime reproduction not attempted because demonstrating cross-caller history reuse requires deployed storage/runtime setup and a product client identity model

**History Read Sink** — `apps/core/functions/harness-processing/session.ts:347-356`

This `history read sink` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async createTurnContext(ephemeralSystem: SystemModelMessage[] = []): Promise<TurnContextSnapshot> {
    const prepareStartedMs = Date.now();
    await this.ensureResolvedRuntime();
    const entries = await this.loadConversationEntries();
    const activeEntries = projectActiveConversationEntries(entries);
    // Snapshot persisted system context separately from chat messages. The
    // harness passes this through prepareStep so long-running tool loops can
    // refresh system prompt parts without duplicating old system rows.
    const systemContextSnapshot = createSystemContextSnapshot(entries);
    let messages = projectEntriesToMessages(activeEntries);
```

**Public Direct Api Authorization Gate** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `public direct API authorization gate` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Caller-Controlled Conversation Key Parse** — `apps/core/functions/harness-processing/integrations.ts:841-850`

This `caller-controlled conversation key parse` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  if (typeof record.eventId !== "string" || typeof record.conversationKey !== "string") {
    throw new Error("Request body must include eventId and conversationKey");
  }

  if (typeof record.agentId !== "string" || record.agentId.trim().length === 0) {
    throw new Error("Request body must include agentId");
  }
  const agentId = normalizeDirectIdentifier("agentId", record.agentId);
  const agent = await agentLoader(account.accountId, agentId);
  if (!agent || agent.status !== "active") {
```

#### Dataflow

HTTP/SSE/async/WebSocket direct API request authenticated with a project/environment runtime key for a publicAccess agent; the caller controls eventId, conversationKey, and agentId in the body. -\> Runtime-key authentication, endpoint path scope check, publicAccess=true gate, reserved-prefix validation, account+agent scoping. -\> Conversation history is loaded and persisted under the resolved conversationKey and reused as model context for later turns.

- **Source:** HTTP/SSE/async/WebSocket direct API request authenticated with a project/environment runtime key for a publicAccess agent; the caller controls eventId, conversationKey, and agentId in the body.

- **Sink:** Conversation history is loaded and persisted under the resolved conversationKey and reused as model context for later turns.

- **Outcome:** A runtime-key holder, or any downstream public client/proxy that can choose conversationKey, can resume or inject into another user-visible conversation if the key is known, predictable, reused, or leaked. That can disclose prior prompts/tool outputs to the model path and can steer subsequent assistant/tool behavior in the victim namespace.

**History Read Sink** — `apps/core/functions/harness-processing/session.ts:347-356`

This `history read sink` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async createTurnContext(ephemeralSystem: SystemModelMessage[] = []): Promise<TurnContextSnapshot> {
    const prepareStartedMs = Date.now();
    await this.ensureResolvedRuntime();
    const entries = await this.loadConversationEntries();
    const activeEntries = projectActiveConversationEntries(entries);
    // Snapshot persisted system context separately from chat messages. The
    // harness passes this through prepareStep so long-running tool loops can
    // refresh system prompt parts without duplicating old system rows.
    const systemContextSnapshot = createSystemContextSnapshot(entries);
    let messages = projectEntriesToMessages(activeEntries);
```

**Public Direct Api Authorization Gate** — `apps/core/functions/harness-processing/integrations.ts:403-412`

This `public direct API authorization gate` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  // A project+environment runtime key works on both the root direct API and the
  // scoped /v1/{project}/agents/{environment}/{endpointId} URL the dashboard
  // advertises. When the scoped path is present it must match the key's
  // environment; the agent itself is chosen by the request body's agentId and
  // loaded against the key's account.
  if (auth?.kind === "deployment") {
    if (publicEndpoint && !deploymentMatchesPath(auth, publicEndpoint)) {
      return unauthorizedResponse();
    }

```

**Caller-Controlled Conversation Key Parse** — `apps/core/functions/harness-processing/integrations.ts:841-850`

This `caller-controlled conversation key parse` location supports `BROODS-DS-029` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  if (typeof record.eventId !== "string" || typeof record.conversationKey !== "string") {
    throw new Error("Request body must include eventId and conversationKey");
  }

  if (typeof record.agentId !== "string" || record.agentId.trim().length === 0) {
    throw new Error("Request body must include agentId");
  }
  const agentId = normalizeDirectIdentifier("agentId", record.agentId);
  const agent = await agentLoader(account.accountId, agentId);
  if (!agent || agent.status !== "active") {
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** HTTP/SSE/async/WebSocket direct API request authenticated with a project/environment runtime key for a publicAccess agent; the caller controls eventId, conversationKey, and agentId in the body.

- **Outcome:** A runtime-key holder, or any downstream public client/proxy that can choose conversationKey, can resume or inject into another user-visible conversation if the key is known, predictable, reused, or leaked. That can disclose prior prompts/tool outputs to the model path and can steer subsequent assistant/tool behavior in the victim namespace.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. A runtime-key holder, or any downstream public client/proxy that can choose conversationKey, can resume or inject into another user-visible conversation if the key is known, predictable, reused, or leaked. That can disclose prior prompts/tool outputs to the model path and can steer subsequent assistant/tool behavior in the victim namespace.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-22"></a>

### [22] Custom environment names are interpolated into Loki and Tempo backfill queries

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | low |
| Confidence rationale | Confidence is based on static_source_control_sink_validation with proof gaps: No live Loki/Tempo parser reproduction was performed because the validation environment lacks the required Convex control plane, gateway runtime deployment key setup, Loki/Tempo backends, and related service configuration.; Exact backend impact for crafted quotes, spaces, braces, repeated labels, and delimiters remains unconfirmed.. |
| Category | Observability query injection |
| CWE | CWE-74 |
| Affected lines | packages/convex/environment.ts:405-437, packages/convex/agentDeployments.ts:200-224, apps/core/functions/harness-processing/integrations.ts:386-400, apps/gateway/src/index.ts:127-141, apps/gateway/src/index.ts:654-672, apps/gateway/src/index.ts:737-751, apps/core/functions/_shared/nats.ts:467-492, packages/convex/environment.ts:426-433, packages/convex/cliSync.ts:2144-2166, packages/convex/cliSync.ts:265-266, packages/convex/agentDeployments.ts:131-161, apps/core/functions/_shared/auth.ts:63-71, apps/core/functions/harness-processing/integrations.ts:390-400, apps/gateway/src/index.ts:127-140, apps/core/functions/_shared/nats.ts:459-491, apps/gateway/src/index.ts:660-662, apps/gateway/src/index.ts:743-751 |

#### Summary

Custom environment names are interpolated into Loki and Tempo backfill queries. A crafted environment name containing quote, brace, space, or tag syntax may alter or break backend observability selectors. Depending on Loki/Tempo parser semantics, this can widen or confuse backfill results and expose logs/traces beyond the intended project/environment scope within the observability backend.

#### Root Cause

The violated invariant is that `Observability query injection` controls must be enforced at the server-side boundary. The implementation lets Authenticated tenant controls a custom environment name stored in Convex. reach fetchLokiBackfill builds a LogQL selector with raw quoted values, and fetchTempoBackfill builds a space-delimited tag filter with the raw environment value. because Runtime deployment records treat environmentSlug as environment.name.toLowerCase(), while custom environment names are only trimmed/non-empty; the gateway then embeds environmentSlug directly into Loki and Tempo query strings..

**Closest Control** — `apps/gateway/src/index.ts:127-136`

This `closest_control` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
          if (!resolved) {
            return json({ error: "Invalid WebSocket token" }, { status: 401 });
          }
```

**Sink** — `apps/gateway/src/index.ts:654-663`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Selectors are built only from server-validated scope, never raw client input.
async function fetchLokiBackfill(
  lokiUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilityLogEntry[]> {
  const selector = `{account_id="${scope.accountId}",project="${scope.projectSlug}",environment="${scope.environmentSlug}"}`;
  const url = new URL(`${lokiUrl}/loki/api/v1/query_range`);
  url.searchParams.set("query", selector);
  url.searchParams.set("limit", String(limit));
```

**Sink** — `apps/gateway/src/index.ts:737-746`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Tag filters are built only from server-validated scope.
async function fetchTempoBackfill(
  tempoUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilitySpanRow[]> {
  const url = new URL(`${tempoUrl}/api/search`);
  const end = Math.floor(Date.now() / 1_000);
  const start = end - 90 * 24 * 60 * 60;
  url.searchParams.set("tags", `account_id=${scope.accountId} project=${scope.projectSlug} environment=${scope.environmentSlug}`);
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink_validation

**Closest Control** — `apps/gateway/src/index.ts:127-136`

This `closest_control` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
          if (!resolved) {
            return json({ error: "Invalid WebSocket token" }, { status: 401 });
          }
```

**Sink** — `apps/gateway/src/index.ts:654-663`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Selectors are built only from server-validated scope, never raw client input.
async function fetchLokiBackfill(
  lokiUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilityLogEntry[]> {
  const selector = `{account_id="${scope.accountId}",project="${scope.projectSlug}",environment="${scope.environmentSlug}"}`;
  const url = new URL(`${lokiUrl}/loki/api/v1/query_range`);
  url.searchParams.set("query", selector);
  url.searchParams.set("limit", String(limit));
```

**Sink** — `apps/gateway/src/index.ts:737-746`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Tag filters are built only from server-validated scope.
async function fetchTempoBackfill(
  tempoUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilitySpanRow[]> {
  const url = new URL(`${tempoUrl}/api/search`);
  const end = Math.floor(Date.now() / 1_000);
  const start = end - 90 * 24 * 60 * 60;
  url.searchParams.set("tags", `account_id=${scope.accountId} project=${scope.projectSlug} environment=${scope.environmentSlug}`);
```

#### Dataflow

Authenticated tenant controls a custom environment name stored in Convex. -\> Runtime deployment records treat environmentSlug as environment.name.toLowerCase(), while custom environment names are only trimmed/non-empty; the gateway then embeds environmentSlug directly into Loki and Tempo query strings. -\> fetchLokiBackfill builds a LogQL selector with raw quoted values, and fetchTempoBackfill builds a space-delimited tag filter with the raw environment value.

- **Source:** Authenticated tenant controls a custom environment name stored in Convex.

- **Sink:** fetchLokiBackfill builds a LogQL selector with raw quoted values, and fetchTempoBackfill builds a space-delimited tag filter with the raw environment value.

- **Outcome:** A crafted environment name containing quote, brace, space, or tag syntax may alter or break backend observability selectors. Depending on Loki/Tempo parser semantics, this can widen or confuse backfill results and expose logs/traces beyond the intended project/environment scope within the observability backend.

**Closest Control** — `apps/gateway/src/index.ts:127-136`

This `closest_control` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          // Extract <project> and <env> from /v1/<project>/<env>/observability/ws
          const obsMatch = url.pathname.match(/^\/v1\/([^/]+)\/([^/]+)\/observability\/ws$/);
          if (!obsMatch) {
            return json({ error: "Invalid observability WebSocket path" }, { status: 400 });
          }

          const resolved = await resolveObservabilityScope(token.trim(), coreBaseUrls);
          if (!resolved) {
            return json({ error: "Invalid WebSocket token" }, { status: 401 });
          }
```

**Sink** — `apps/gateway/src/index.ts:654-663`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Selectors are built only from server-validated scope, never raw client input.
async function fetchLokiBackfill(
  lokiUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilityLogEntry[]> {
  const selector = `{account_id="${scope.accountId}",project="${scope.projectSlug}",environment="${scope.environmentSlug}"}`;
  const url = new URL(`${lokiUrl}/loki/api/v1/query_range`);
  url.searchParams.set("query", selector);
  url.searchParams.set("limit", String(limit));
```

**Sink** — `apps/gateway/src/index.ts:737-746`

This `sink` location supports `BROODS-DS-027` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
// Tag filters are built only from server-validated scope.
async function fetchTempoBackfill(
  tempoUrl: string,
  scope: ObservabilityScope,
  limit: number,
): Promise<ObservabilitySpanRow[]> {
  const url = new URL(`${tempoUrl}/api/search`);
  const end = Math.floor(Date.now() / 1_000);
  const start = end - 90 * 24 * 60 * 60;
  url.searchParams.set("tags", `account_id=${scope.accountId} project=${scope.projectSlug} environment=${scope.environmentSlug}`);
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Authenticated tenant controls a custom environment name stored in Convex.

- **Outcome:** A crafted environment name containing quote, brace, space, or tag syntax may alter or break backend observability selectors. Depending on Loki/Tempo parser semantics, this can widen or confuse backfill results and expose logs/traces beyond the intended project/environment scope within the observability backend.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. A crafted environment name containing quote, brace, space, or tag syntax may alter or break backend observability selectors. Depending on Loki/Tempo parser semantics, this can widen or confuse backfill results and expose logs/traces beyond the intended project/environment scope within the observability backend.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Escape or parameterize tenant-controlled values before building Loki/Tempo selectors and add tests with delimiter, quote, and matcher injection payloads.

Tests:
- Add query-construction tests containing quotes, braces, matchers, and pipeline delimiters in environment names.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-23"></a>

### [23] Workspace bash confinement can be bypassed through runtime path construction

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: No live sandbox command was run to demonstrate a concrete computed-path payload against Lambda, Kubernetes, Daytona, Vercel, or E2B.; Exact data exposure depends on provider filesystem contents, persistent home/cache state, mounts, and injected environment/configuration.. |
| Category | Sandbox or workspace isolation bypass |
| CWE | CWE-284 |
| Affected lines | apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/bash.tool.ts:185-211, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617, apps/core/functions/_shared/workspaces.ts:1-8, apps/core/functions/harness-processing/sandbox/utils.ts:30-45, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:586-610, apps/core/functions/harness-processing/tools/filesystem-utils.ts:328-337, apps/core/functions/harness-processing/tools/bash.tool.ts:178-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:103-118, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:58-78, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/_shared/sandbox.ts:9-15, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/sst.config.ts:844-869, apps/core/sst.config.ts:1062-1067, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:411-430, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/index.ts:119-130, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:411-430, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:47-53, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:44-49, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:36-39, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/functions/_shared/workspaces.ts:1-8, apps/core/functions/_shared/storage/sandbox-config.ts:42-49, apps/core/functions/harness-processing/tools/bash.tool.ts:178-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:47-52, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:30-39, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/functions/harness-processing/sandbox/types.ts:52-54, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/bash.tool.ts:100-176, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:34-49, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:34-53, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:58-78, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:30-39, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/bash.tool.ts:198-211, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/sst.config.ts:844-873, apps/core/sst.config.ts:1028-1069, apps/core/functions/_shared/sandbox.ts:9-15, apps/core/functions/harness-processing/tools/filesystem-utils.ts:153-184, apps/core/functions/harness-processing/handler.ts:915-925, apps/docs/docs/workspace/sandbox/lambda.md:232-241, apps/docs/docs/workspace/sandbox/index.md:320-328, apps/core/functions/harness-processing/tools/bash.tool.ts:178-213, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-321, apps/core/functions/harness-processing/tools/filesystem-utils.ts:103-118, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617, apps/core/tests/filesystem-tool.test.ts:174-192, apps/core/functions/harness-processing/tools/bash.tool.ts:184-212, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-380, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-381, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:44-49, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78 |

#### Summary

Workspace bash confinement can be bypassed through runtime path construction. A malicious command can build or expand paths at runtime to read or write outside the selected workspace directory inside the sandbox, with blast radius depending on provider mounts and pod-local state.

#### Root Cause

The violated invariant is that `Sandbox or workspace isolation bypass` controls must be enforced at the server-side boundary. The implementation lets Model-, user-, or prompt-controlled bash tool command in an agent session with a workspace-backed sandbox and sufficient tool execution permission. reach runSandbox sends the command to the configured sandbox provider; Kubernetes wraps it as cd \<workspace\>; \<shell\> without chrooting or otherwise confining filesystem syscalls. because The bash workspace guard performs regex checks over the literal command text, then executes the unchanged shell in a real shell from the workspace directory; runtime expansion/path construction is not represented in the preflight text..

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control Regex** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control_regex` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control Regex** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control_regex` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Dataflow

Model-, user-, or prompt-controlled bash tool command in an agent session with a workspace-backed sandbox and sufficient tool execution permission. -\> The bash workspace guard performs regex checks over the literal command text, then executes the unchanged shell in a real shell from the workspace directory; runtime expansion/path construction is not represented in the preflight text. -\> runSandbox sends the command to the configured sandbox provider; Kubernetes wraps it as cd \<workspace\>; \<shell\> without chrooting or otherwise confining filesystem syscalls.

- **Source:** Model-, user-, or prompt-controlled bash tool command in an agent session with a workspace-backed sandbox and sufficient tool execution permission.

- **Sink:** runSandbox sends the command to the configured sandbox provider; Kubernetes wraps it as cd \<workspace\>; \<shell\> without chrooting or otherwise confining filesystem syscalls.

- **Outcome:** A malicious command can build or expand paths at runtime to read or write outside the selected workspace directory inside the sandbox, with blast radius depending on provider mounts and pod-local state.

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control Regex** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control_regex` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-019` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Model-, user-, or prompt-controlled bash tool command in an agent session with a workspace-backed sandbox and sufficient tool execution permission.

- **Outcome:** A malicious command can build or expand paths at runtime to read or write outside the selected workspace directory inside the sandbox, with blast radius depending on provider mounts and pod-local state.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. A malicious command can build or expand paths at runtime to read or write outside the selected workspace directory inside the sandbox, with blast radius depending on provider mounts and pod-local state.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the isolation boundary in the sandbox provider or network policy itself, not only with command text scanning; add provider-specific tests that prove blocked filesystem, option, privilege, and egress cases fail closed.

Tests:
- Add provider-level isolation tests for blocked absolute paths, shell expansion, privileged options, and private-network egress.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-24"></a>

### [24] Environment runtime keys can poll async status results for other account agents

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static source/control/sink validation; runtime reproduction not attempted because exercising DynamoDB async result storage and deployed Function URL auth requires unavailable AWS/service setup with proof gaps: No live DynamoDB result was created and polled under two different endpoint scopes.; Exploitability depends on status id exposure, predictability, reuse, or attacker-controlled event IDs.. |
| Category | Authorization bypass / IDOR |
| CWE | CWE-639, CWE-862 |
| Affected lines | apps/core/functions/harness-processing/integrations.ts:207-238, apps/core/functions/harness-processing/integrations.ts:942-959, apps/core/functions/harness-processing/handler.ts:965-981, apps/core/functions/harness-processing/async-agent-result.ts:66-73, apps/core/functions/harness-processing/async-agent-result.ts:21-56, packages/broods/src/client.ts:258-272, packages/broods/src/client.ts:508-520, apps/core/functions/harness-processing/integrations.ts:215-227, apps/core/functions/harness-processing/integrations.ts:942-958, apps/core/functions/harness-processing/integrations.ts:1060-1068, apps/core/functions/harness-processing/handler.ts:965-981, apps/core/tests/integrations.test.ts:850-880, apps/core/functions/harness-processing/integrations.ts:215-227, apps/core/functions/harness-processing/integrations.ts:942-958, apps/core/functions/harness-processing/handler.ts:965-980, packages/broods/src/client.ts:476-482, apps/docs/docs/sdk.md:68-75, apps/core/functions/harness-processing/integrations.ts:215-227, apps/core/functions/harness-processing/integrations.ts:942-958, apps/core/functions/harness-processing/handler.ts:965-981, apps/core/functions/harness-processing/async-agent-result.ts:66-73, packages/broods/src/client.ts:456-482, apps/core/functions/harness-processing/integrations.ts:215-227, apps/core/functions/harness-processing/integrations.ts:408-423, apps/core/functions/harness-processing/integrations.ts:942-959, apps/core/tests/integrations.test.ts:850-885, apps/core/functions/harness-processing/integrations.ts:215-227, apps/core/functions/harness-processing/integrations.ts:386-410, apps/core/functions/harness-processing/integrations.ts:942-958, apps/core/functions/harness-processing/handler.ts:965-982, apps/core/functions/_shared/auth.ts:60-71, apps/core/functions/harness-processing/async-agent-result.ts:22-32 |

#### Summary

Environment runtime keys can poll async status results for other account agents. If the attacker knows or can predict a public async event id for a public or private agent in another environment of the same account, the runtime key can retrieve the result or approval metadata during the seven-day async-result TTL.

#### Root Cause

The violated invariant is that `Authorization bypass / IDOR` controls must be enforced at the server-side boundary. The implementation lets Attacker with a valid fp_agent runtime API key controls GET /status/\<publicEventId\>?agentId=\<agentId\>. reach handleStatusRequest returns async result status, response, error, or approvals from DynamoDB by eventId. because Status routes require bearer auth, and deployment auth is allowed, but only the account is used to derive the lookup key..

**Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Status Response Data Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `status response data sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Data Return Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `data_return_sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static source/control/sink validation; runtime reproduction not attempted because exercising DynamoDB async result storage and deployed Function URL auth requires unavailable AWS/service setup

**Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Status Response Data Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `status response data sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Data Return Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `data_return_sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

#### Dataflow

Attacker with a valid fp_agent runtime API key controls GET /status/\<publicEventId\>?agentId=\<agentId\>. -\> Status routes require bearer auth, and deployment auth is allowed, but only the account is used to derive the lookup key. -\> handleStatusRequest returns async result status, response, error, or approvals from DynamoDB by eventId.

- **Source:** Attacker with a valid fp_agent runtime API key controls GET /status/\<publicEventId\>?agentId=\<agentId\>.

- **Sink:** handleStatusRequest returns async result status, response, error, or approvals from DynamoDB by eventId.

- **Outcome:** If the attacker knows or can predict a public async event id for a public or private agent in another environment of the same account, the runtime key can retrieve the result or approval metadata during the seven-day async-result TTL.

**Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Status Response Data Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `status response data sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

**Data Return Sink** — `apps/core/functions/harness-processing/handler.ts:965-974`

This `data_return_sink` location supports `BROODS-DS-005` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
async function handleStatusRequest(event: StatusInboundEvent): Promise<LambdaResponse> {
  const result = await getAsyncAgentResult(event.eventId);
  if (!result) {
    return jsonResponse(404, {
      eventId: event.publicEventId,
      status: "not_found",
    });
  }

  return jsonResponse(200, {
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Attacker with a valid fp_agent runtime API key controls GET /status/\<publicEventId\>?agentId=\<agentId\>.

- **Outcome:** If the attacker knows or can predict a public async event id for a public or private agent in another environment of the same account, the runtime key can retrieve the result or approval metadata during the seven-day async-result TTL.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. If the attacker knows or can predict a public async event id for a public or private agent in another environment of the same account, the runtime key can retrieve the result or approval metadata during the seven-day async-result TTL.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the intended role and object-scope check at the server-side entry point before returning secrets or mutating protected resources; add regression tests for member, admin, scoped-key, and cross-environment cases.

Tests:
- Add authorization tests proving a plain member or scoped key cannot access the protected object.
- Add positive tests proving the intended owner/admin or exact scoped principal still works.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-25"></a>

### [25] Workspace-backed bash restriction can be bypassed through heredoc body stripping

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: No live shell command was executed against the real sandbox providers in this validation phase.; The exact files reachable outside the workspace depend on provider image, mounts, env vars, persistent home state, and account configuration.. |
| Category | Sandbox or workspace isolation bypass |
| CWE | CWE-284 |
| Affected lines | apps/core/functions/harness-processing/tools/bash.tool.ts:198-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:103-118, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:47-52, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:44-49, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:36-39, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-321, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/bash.tool.ts:178-210, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/tests/filesystem-tool.test.ts:195-208, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-318, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/bash.tool.ts:184-211, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:58-78, apps/core/tests/filesystem-tool.test.ts:174-205, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-321, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/bash.tool.ts:198-210, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:44-49, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:36-39, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:47-53, apps/core/tests/filesystem-tool.test.ts:174-208, apps/core/functions/harness-processing/tools/bash.tool.ts:178-212, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/filesystem-utils.ts:103-123, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/tests/filesystem-tool.test.ts:174-208, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/filesystem-utils.ts:103-118, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-617, apps/core/tests/filesystem-tool.test.ts:195-208, apps/core/functions/harness-processing/tools/bash.tool.ts:178-210, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-320, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/sandbox/vercel-executor.ts:47-52, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:122-135, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:615-618, apps/core/functions/harness-processing/sandbox/e2b-executor.ts:30-39, apps/core/functions/harness-processing/sandbox/lambda-executor.ts:70-78, apps/core/functions/harness-processing/sandbox/types.ts:52-54, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/sandbox/jobs.ts:65-85, apps/core/tests/filesystem-tool.test.ts:174-207, apps/core/functions/harness-processing/tools/bash.tool.ts:184-212, apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-380, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-381, apps/core/functions/harness-processing/sandbox/daytona-executor.ts:44-49, apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-380, apps/core/functions/harness-processing/tools/bash.tool.ts:198-211 |

#### Summary

Workspace-backed bash restriction can be bypassed through heredoc body stripping. A successful exploit can read, write, or execute against files outside the intended workspace directory but still inside the sandbox environment. Likely targets include persistent sandbox home state, tool caches, staged credentials, mounted files, lifecycle-installed artifacts, and other provider-visible paths. This is not evidence of host or Kubernetes node escape.

#### Root Cause

The violated invariant is that `Sandbox or workspace isolation bypass` controls must be enforced at the server-side boundary. The implementation lets An untrusted direct API caller, public deployment caller, or signed channel user can supply prompt content that influences the agent loop. If the configured agent exposes a workspace-backed sandbox and the model calls the bash tool, the attacker-controlled content can steer the generated command. In bypass permission mode the call runs automatically; in ask/edit modes the attack also depends on approval of the tool call. reach runSandbox forwards the raw command to sandbox executors. Kubernetes wraps it as bash -lc "cd \<workspace\>; \<shell\>"; Vercel uses bash -lc request.code with cwd; Daytona and E2B execute request.code through provider command APIs. because bash.tool.ts applies outsideWorkspaceCommand only when a workspace is present. That control is a lexical scan of the command after stripHereDocBodies removes heredoc bodies, followed by runtime-name checks..

**Root Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-372`

This `root_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function stripHereDocBodies(command: string): string {
  const lines = command.split("\n");
  const kept: string[] = [];
  let marker: string | undefined;
  for (const line of lines) {
    if (marker) {
      if (line.trim() === marker) {
        marker = undefined;
      }
      continue;
```

**Entrypoint And Closest Control** — `apps/core/functions/harness-processing/tools/bash.tool.ts:198-207`

This `entrypoint_and_closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const outsideWorkspace = ws ? outsideWorkspaceCommand(trimmed) : undefined;
          if (outsideWorkspace) {
            return toolError(outsideWorkspace);
          }
          const disallowed = disallowedRuntimeCommand(sandbox, trimmed);
          if (disallowed) {
            return toolError(disallowed);
          }
          if (background === true) {
            return await dispatchBackground(context, ws, sandbox, trimmed, options.toolCallId);
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Root Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-372`

This `root_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function stripHereDocBodies(command: string): string {
  const lines = command.split("\n");
  const kept: string[] = [];
  let marker: string | undefined;
  for (const line of lines) {
    if (marker) {
      if (line.trim() === marker) {
        marker = undefined;
      }
      continue;
```

**Entrypoint And Closest Control** — `apps/core/functions/harness-processing/tools/bash.tool.ts:198-207`

This `entrypoint_and_closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const outsideWorkspace = ws ? outsideWorkspaceCommand(trimmed) : undefined;
          if (outsideWorkspace) {
            return toolError(outsideWorkspace);
          }
          const disallowed = disallowedRuntimeCommand(sandbox, trimmed);
          if (disallowed) {
            return toolError(disallowed);
          }
          if (background === true) {
            return await dispatchBackground(context, ws, sandbox, trimmed, options.toolCallId);
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Dataflow

An untrusted direct API caller, public deployment caller, or signed channel user can supply prompt content that influences the agent loop. If the configured agent exposes a workspace-backed sandbox and the model calls the bash tool, the attacker-controlled content can steer the generated command. In bypass permission mode the call runs automatically; in ask/edit modes the attack also depends on approval of the tool call. -\> bash.tool.ts applies outsideWorkspaceCommand only when a workspace is present. That control is a lexical scan of the command after stripHereDocBodies removes heredoc bodies, followed by runtime-name checks. -\> runSandbox forwards the raw command to sandbox executors. Kubernetes wraps it as bash -lc "cd \<workspace\>; \<shell\>"; Vercel uses bash -lc request.code with cwd; Daytona and E2B execute request.code through provider command APIs.

- **Source:** An untrusted direct API caller, public deployment caller, or signed channel user can supply prompt content that influences the agent loop. If the configured agent exposes a workspace-backed sandbox and the model calls the bash tool, the attacker-controlled content can steer the generated command. In bypass permission mode the call runs automatically; in ask/edit modes the attack also depends on approval of the tool call.

- **Sink:** runSandbox forwards the raw command to sandbox executors. Kubernetes wraps it as bash -lc "cd \<workspace\>; \<shell\>"; Vercel uses bash -lc request.code with cwd; Daytona and E2B execute request.code through provider command APIs.

- **Outcome:** A successful exploit can read, write, or execute against files outside the intended workspace directory but still inside the sandbox environment. Likely targets include persistent sandbox home state, tool caches, staged credentials, mounted files, lifecycle-installed artifacts, and other provider-visible paths. This is not evidence of host or Kubernetes node escape.

**Root Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:363-372`

This `root_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function stripHereDocBodies(command: string): string {
  const lines = command.split("\n");
  const kept: string[] = [];
  let marker: string | undefined;
  for (const line of lines) {
    if (marker) {
      if (line.trim() === marker) {
        marker = undefined;
      }
      continue;
```

**Entrypoint And Closest Control** — `apps/core/functions/harness-processing/tools/bash.tool.ts:198-207`

This `entrypoint_and_closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
          const outsideWorkspace = ws ? outsideWorkspaceCommand(trimmed) : undefined;
          if (outsideWorkspace) {
            return toolError(outsideWorkspace);
          }
          const disallowed = disallowedRuntimeCommand(sandbox, trimmed);
          if (disallowed) {
            return toolError(disallowed);
          }
          if (background === true) {
            return await dispatchBackground(context, ws, sandbox, trimmed, options.toolCallId);
```

**Closest Control** — `apps/core/functions/harness-processing/tools/filesystem-utils.ts:299-308`

This `closest_control` location supports `BROODS-DS-008` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export function outsideWorkspaceCommand(command: string): string | undefined {
  const scanned = stripHereDocBodies(command);
  if (/(^|[\s;&|()])cd\s+(?:--\s+)?(?:\.\.(?:[\/\s;&|)]|$)|\/(?!dev\/null(?:\s|$)))/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:pushd|popd)\b/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
  }
  if (/(^|[\s;&|()])(?:find|du|tree)\s+\/(?:\s|$)/.test(scanned)) {
    return "Error: bash commands must stay in the workspace directory";
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An untrusted direct API caller, public deployment caller, or signed channel user can supply prompt content that influences the agent loop. If the configured agent exposes a workspace-backed sandbox and the model calls the bash tool, the attacker-controlled content can steer the generated command. In bypass permission mode the call runs automatically; in ask/edit modes the attack also depends on approval of the tool call.

- **Outcome:** A successful exploit can read, write, or execute against files outside the intended workspace directory but still inside the sandbox environment. Likely targets include persistent sandbox home state, tool caches, staged credentials, mounted files, lifecycle-installed artifacts, and other provider-visible paths. This is not evidence of host or Kubernetes node escape.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. A successful exploit can read, write, or execute against files outside the intended workspace directory but still inside the sandbox environment. Likely targets include persistent sandbox home state, tool caches, staged credentials, mounted files, lifecycle-installed artifacts, and other provider-visible paths. This is not evidence of host or Kubernetes node escape.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the isolation boundary in the sandbox provider or network policy itself, not only with command text scanning; add provider-specific tests that prove blocked filesystem, option, privilege, and egress cases fail closed.

Tests:
- Add provider-level isolation tests for blocked absolute paths, shell expansion, privileged options, and private-network egress.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-26"></a>

### [26] Model provider baseURL validation may allow DNS-to-private SSRF through AI SDK clients

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: provider SDK redirect and error/response exposure behavior; production egress controls and internal-network reachability. |
| Category | SSRF / destination validation bypass |
| CWE | CWE-918 |
| Affected lines | apps/core/functions/_shared/http.ts:87-107, apps/core/functions/_shared/storage/agent-config.ts:508-518, apps/core/functions/harness-processing/provider.ts:33-50, apps/core/functions/harness-processing/harness.ts:153-154, apps/core/functions/harness-processing/harness.ts:593-602, apps/core/functions/harness-processing/compaction.ts:52-58, apps/core/functions/_shared/http.ts:87-92, apps/core/functions/_shared/storage/agent-config.ts:513-518, apps/core/functions/harness-processing/provider.ts:33-50, apps/core/functions/harness-processing/harness.ts:593-601, apps/core/functions/_shared/storage/agent-config.ts:508-518, apps/core/functions/_shared/http.ts:87-130, apps/core/functions/harness-processing/provider.ts:33-53, apps/core/functions/harness-processing/harness.ts:153 |

#### Summary

Model provider baseURL validation may allow DNS-to-private SSRF through AI SDK clients. Every model invocation or compaction using a malicious provider baseURL may originate server-side HTTP requests from the harness runtime to internal/private destinations. Custom headers/api keys may also be sent to the attacker-controlled endpoint, and internal service responses could influence model-call error paths.

#### Root Cause

The violated invariant is that `SSRF / destination validation bypass` controls must be enforced at the server-side boundary. The implementation lets An authenticated account or agent config writer can set config.provider.\<provider\>.baseURL to an attacker-controlled HTTPS hostname in the agent configuration. reach resolveConfiguredModel passes the providerConfig, including baseURL and custom headers, into AI SDK provider constructors; harness execution then calls streamText/generateText with the resolved model. because Provider baseURL uses assertPublicHttpsUrl, which validates hostname strings but does not pin DNS resolution or enforce connect-time private-IP blocking..

**Closest Control** — `apps/core/functions/_shared/storage/agent-config.ts:513-518`

This `closest_control` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const config = value as Record<string, unknown>;
  assertOptionalString(config.apiKey, `config.provider.${providerName}.apiKey`);
  assertOptionalString(config.baseURL, `config.provider.${providerName}.baseURL`);
  if (typeof config.baseURL === "string") {
    assertPublicHttpsUrl(config.baseURL, `config.provider.${providerName}.baseURL`);
  }
```

**Agent Model Invocation Sink** — `apps/core/functions/harness-processing/harness.ts:153-154`

This `agent model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(agentConfig);
  const lifecycle = createAgentLifecycleEmitter(session, agentConfig);
```

**Compaction Model Invocation Sink** — `apps/core/functions/harness-processing/compaction.ts:52-58`

This `compaction model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(input.agentConfig);
  const providerOptions = providerOptionsFromModelConfig(input.agentConfig);
  const startedAt = Date.now();
  const result = await generateText({
    ...modelSettingsFromModelConfig(input.agentConfig),
    model: configuredModel.model,
    system: DEFAULT_COMPACTION_PROMPT,
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Closest Control** — `apps/core/functions/_shared/storage/agent-config.ts:513-518`

This `closest_control` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const config = value as Record<string, unknown>;
  assertOptionalString(config.apiKey, `config.provider.${providerName}.apiKey`);
  assertOptionalString(config.baseURL, `config.provider.${providerName}.baseURL`);
  if (typeof config.baseURL === "string") {
    assertPublicHttpsUrl(config.baseURL, `config.provider.${providerName}.baseURL`);
  }
```

**Agent Model Invocation Sink** — `apps/core/functions/harness-processing/harness.ts:153-154`

This `agent model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(agentConfig);
  const lifecycle = createAgentLifecycleEmitter(session, agentConfig);
```

**Compaction Model Invocation Sink** — `apps/core/functions/harness-processing/compaction.ts:52-58`

This `compaction model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(input.agentConfig);
  const providerOptions = providerOptionsFromModelConfig(input.agentConfig);
  const startedAt = Date.now();
  const result = await generateText({
    ...modelSettingsFromModelConfig(input.agentConfig),
    model: configuredModel.model,
    system: DEFAULT_COMPACTION_PROMPT,
```

#### Dataflow

An authenticated account or agent config writer can set config.provider.\<provider\>.baseURL to an attacker-controlled HTTPS hostname in the agent configuration. -\> Provider baseURL uses assertPublicHttpsUrl, which validates hostname strings but does not pin DNS resolution or enforce connect-time private-IP blocking. -\> resolveConfiguredModel passes the providerConfig, including baseURL and custom headers, into AI SDK provider constructors; harness execution then calls streamText/generateText with the resolved model.

- **Source:** An authenticated account or agent config writer can set config.provider.\<provider\>.baseURL to an attacker-controlled HTTPS hostname in the agent configuration.

- **Sink:** resolveConfiguredModel passes the providerConfig, including baseURL and custom headers, into AI SDK provider constructors; harness execution then calls streamText/generateText with the resolved model.

- **Outcome:** Every model invocation or compaction using a malicious provider baseURL may originate server-side HTTP requests from the harness runtime to internal/private destinations. Custom headers/api keys may also be sent to the attacker-controlled endpoint, and internal service responses could influence model-call error paths.

**Closest Control** — `apps/core/functions/_shared/storage/agent-config.ts:513-518`

This `closest_control` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const config = value as Record<string, unknown>;
  assertOptionalString(config.apiKey, `config.provider.${providerName}.apiKey`);
  assertOptionalString(config.baseURL, `config.provider.${providerName}.baseURL`);
  if (typeof config.baseURL === "string") {
    assertPublicHttpsUrl(config.baseURL, `config.provider.${providerName}.baseURL`);
  }
```

**Agent Model Invocation Sink** — `apps/core/functions/harness-processing/harness.ts:153-154`

This `agent model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(agentConfig);
  const lifecycle = createAgentLifecycleEmitter(session, agentConfig);
```

**Compaction Model Invocation Sink** — `apps/core/functions/harness-processing/compaction.ts:52-58`

This `compaction model invocation sink` location supports `BROODS-DS-018` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  const configuredModel = resolveConfiguredModel(input.agentConfig);
  const providerOptions = providerOptionsFromModelConfig(input.agentConfig);
  const startedAt = Date.now();
  const result = await generateText({
    ...modelSettingsFromModelConfig(input.agentConfig),
    model: configuredModel.model,
    system: DEFAULT_COMPACTION_PROMPT,
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An authenticated account or agent config writer can set config.provider.\<provider\>.baseURL to an attacker-controlled HTTPS hostname in the agent configuration.

- **Outcome:** Every model invocation or compaction using a malicious provider baseURL may originate server-side HTTP requests from the harness runtime to internal/private destinations. Custom headers/api keys may also be sent to the attacker-controlled endpoint, and internal service responses could influence model-call error paths.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. Every model invocation or compaction using a malicious provider baseURL may originate server-side HTTP requests from the harness runtime to internal/private destinations. Custom headers/api keys may also be sent to the attacker-controlled endpoint, and internal service responses could influence model-call error paths.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Resolve and pin outbound destinations at request time, reject private/link-local/metadata addresses after DNS resolution, and re-check redirects or transport-level target addresses before connecting.

Tests:
- Add URL validation tests for DNS rebinding, private CIDRs, metadata addresses, IPv6, and redirect behavior.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-27"></a>

### [27] Restricted Kubernetes sandbox network policy allows DNS egress to any destination

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: No live NetworkPolicy object was applied to a real cluster/CNI during validation.; The exact exploitability depends on cluster DNS topology, CNI NetworkPolicy semantics, and whether private/link-local resolvers are reachable on port 53.. |
| Category | Network policy bypass |
| CWE | CWE-284 |
| Affected lines | apps/core/functions/harness-processing/tools/custom-tool-executor.ts:127-130, apps/core/functions/harness-processing/tools/custom-tool-executor.ts:529-547, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-492, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:495-503, apps/core/functions/_shared/storage/sandbox-config.ts:243-261, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-503, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:487-493, apps/core/functions/harness-processing/tools/bash.tool.ts:184-210, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-489, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:487-503, apps/core/functions/account-manage/handler.ts:638-666, apps/core/functions/account-manage/account-tools.ts:21-35, apps/core/functions/_shared/storage/account-tools.ts:87-125, apps/core/functions/harness-processing/tools/account-tool.tool.ts:11-27, apps/core/functions/harness-processing/tools/custom-tool-worker.ts:50-70, apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-493 |

#### Summary

Restricted Kubernetes sandbox network policy allows DNS egress to any destination. Untrusted sandbox or custom-tool code may be able to reach private, link-local, cluster, or metadata-adjacent resolvers on port 53, or use DNS as an exfiltration channel, despite policy text intending to block cluster/private/metadata ranges. Later validation should confirm CNI semantics and cluster resolver placement, but the policy object itself grants the path.

#### Root Cause

The violated invariant is that `Network policy bypass` controls must be enforced at the server-side boundary. The implementation lets Account-controlled uploaded custom tools, and potentially account-configured Kubernetes sandbox workloads, execute untrusted code inside pods whose network mode may be restricted. reach A generated Kubernetes NetworkPolicy permits egress on TCP/UDP port 53 to any destination for restricted sandboxes. because customToolExecutorConfig says uploaded tools may call external APIs but never the cluster, node metadata service, or private ranges; it sets allowCidrs 0.0.0.0/0 with denyCidrs for private/link-local/local/CGNAT ranges. The deny list does not apply to the separate DNS egress rule..

**Root Control** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `root_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Closest Control** — `apps/core/functions/harness-processing/tools/custom-tool-executor.ts:529-538`

This `closest_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function customToolExecutorConfig(): Parameters<typeof createSandboxExecutor>[0] {
  // createSandboxExecutor only creates a local client object. Pod lookup,
  // first-use creation, and idle resume happen inside executor.run/runBackground.
  return {
    provider: "kubernetes",
    persistent: true,
    // Uploaded tools return results via HTTP callback, never via durable disk, so
    // skip the home PVC: the pod still outlives the request for detached jobs, but
    // cold-start drops from ~22s to ~5s (no cloud-volume create+attach).
    // Do not add onCreate hooks to this ephemeral-home config: the marker would
```

**Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:495-503`

This `sink` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const body = {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name, namespace: k8sNamespace },
      spec: {
        podSelector: { matchLabels: { [SANDBOX_NAME_LABEL]: name } },
        policyTypes: ["Egress"],
        egress,
      },
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Root Control** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `root_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Closest Control** — `apps/core/functions/harness-processing/tools/custom-tool-executor.ts:529-538`

This `closest_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function customToolExecutorConfig(): Parameters<typeof createSandboxExecutor>[0] {
  // createSandboxExecutor only creates a local client object. Pod lookup,
  // first-use creation, and idle resume happen inside executor.run/runBackground.
  return {
    provider: "kubernetes",
    persistent: true,
    // Uploaded tools return results via HTTP callback, never via durable disk, so
    // skip the home PVC: the pod still outlives the request for detached jobs, but
    // cold-start drops from ~22s to ~5s (no cloud-volume create+attach).
    // Do not add onCreate hooks to this ephemeral-home config: the marker would
```

**Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:495-503`

This `sink` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const body = {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name, namespace: k8sNamespace },
      spec: {
        podSelector: { matchLabels: { [SANDBOX_NAME_LABEL]: name } },
        policyTypes: ["Egress"],
        egress,
      },
```

#### Dataflow

Account-controlled uploaded custom tools, and potentially account-configured Kubernetes sandbox workloads, execute untrusted code inside pods whose network mode may be restricted. -\> customToolExecutorConfig says uploaded tools may call external APIs but never the cluster, node metadata service, or private ranges; it sets allowCidrs 0.0.0.0/0 with denyCidrs for private/link-local/local/CGNAT ranges. The deny list does not apply to the separate DNS egress rule. -\> A generated Kubernetes NetworkPolicy permits egress on TCP/UDP port 53 to any destination for restricted sandboxes.

- **Source:** Account-controlled uploaded custom tools, and potentially account-configured Kubernetes sandbox workloads, execute untrusted code inside pods whose network mode may be restricted.

- **Sink:** A generated Kubernetes NetworkPolicy permits egress on TCP/UDP port 53 to any destination for restricted sandboxes.

- **Outcome:** Untrusted sandbox or custom-tool code may be able to reach private, link-local, cluster, or metadata-adjacent resolvers on port 53, or use DNS as an exfiltration channel, despite policy text intending to block cluster/private/metadata ranges. Later validation should confirm CNI semantics and cluster resolver placement, but the policy object itself grants the path.

**Root Control** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:472-481`

This `root_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
  async #ensureNetworkPolicy(k8sNamespace: string, name: string): Promise<void> {
    const network = this.#config.network ?? { mode: "deny-all" as const };
    if (network.mode === "allow-all") {
      await this.#deleteNetworkPolicy(k8sNamespace, name);
      return;
    }
    if (network.mode === "restricted" && (network.allowDomains?.length ?? 0) > 0) {
      logWarn("kubernetes sandbox ignores restricted network domain allowlist; only CIDRs are enforced", {
        allowDomains: network.allowDomains?.length ?? 0,
      });
```

**Closest Control** — `apps/core/functions/harness-processing/tools/custom-tool-executor.ts:529-538`

This `closest_control` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
function customToolExecutorConfig(): Parameters<typeof createSandboxExecutor>[0] {
  // createSandboxExecutor only creates a local client object. Pod lookup,
  // first-use creation, and idle resume happen inside executor.run/runBackground.
  return {
    provider: "kubernetes",
    persistent: true,
    // Uploaded tools return results via HTTP callback, never via durable disk, so
    // skip the home PVC: the pod still outlives the request for detached jobs, but
    // cold-start drops from ~22s to ~5s (no cloud-volume create+attach).
    // Do not add onCreate hooks to this ephemeral-home config: the marker would
```

**Sink** — `apps/core/functions/harness-processing/sandbox/kubernetes-executor.ts:495-503`

This `sink` location supports `BROODS-DS-010` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
    const body = {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name, namespace: k8sNamespace },
      spec: {
        podSelector: { matchLabels: { [SANDBOX_NAME_LABEL]: name } },
        policyTypes: ["Egress"],
        egress,
      },
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** Account-controlled uploaded custom tools, and potentially account-configured Kubernetes sandbox workloads, execute untrusted code inside pods whose network mode may be restricted.

- **Outcome:** Untrusted sandbox or custom-tool code may be able to reach private, link-local, cluster, or metadata-adjacent resolvers on port 53, or use DNS as an exfiltration channel, despite policy text intending to block cluster/private/metadata ranges. Later validation should confirm CNI semantics and cluster resolver placement, but the policy object itself grants the path.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. Untrusted sandbox or custom-tool code may be able to reach private, link-local, cluster, or metadata-adjacent resolvers on port 53, or use DNS as an exfiltration channel, despite policy text intending to block cluster/private/metadata ranges. Later validation should confirm CNI semantics and cluster resolver placement, but the policy object itself grants the path.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Enforce the isolation boundary in the sandbox provider or network policy itself, not only with command text scanning; add provider-specific tests that prove blocked filesystem, option, privilege, and egress cases fail closed.

Tests:
- Add provider-level isolation tests for blocked absolute paths, shell expansion, privileged options, and private-network egress.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

<a id="finding-28"></a>

### [28] Lifecycle webhook URL validation may allow DNS-rebinding SSRF to private targets

| Field | Value |
| --- | --- |
| Severity | low |
| Confidence | medium |
| Confidence rationale | Confidence is based on static_source_control_sink with proof gaps: production Lambda egress policy and private-network reachability; DNS rebinding timing and TLS certificate behavior against practical internal HTTPS targets. |
| Category | SSRF / destination validation bypass |
| CWE | CWE-918 |
| Affected lines | apps/core/functions/_shared/storage/agent-config.ts:641-668, apps/core/functions/_shared/http.ts:87-106, apps/core/functions/_shared/http.ts:109-130, apps/core/functions/_shared/webhook.ts:14-28, apps/core/functions/harness-processing/lifecycle.ts:33-64, apps/core/functions/_shared/storage/agent-config.ts:641-668, apps/core/functions/_shared/http.ts:87-128, apps/core/functions/harness-processing/lifecycle.ts:33-63, apps/core/functions/_shared/webhook.ts:14-28, apps/core/functions/_shared/http.ts:87-107, apps/core/functions/_shared/http.ts:109-130, apps/core/functions/_shared/webhook.ts:14-28, apps/core/functions/harness-processing/lifecycle.ts:29-64, apps/core/functions/_shared/storage/agent-config.ts:622-670, packages/convex/webhooks.ts:150-169, apps/core/functions/_shared/storage/agent-config.ts:622-669, apps/core/functions/_shared/http.ts:87-130, apps/core/functions/harness-processing/lifecycle.ts:33-64, apps/core/functions/_shared/webhook.ts:14-28, apps/core/functions/_shared/storage/agent-config.ts:622-668, apps/core/functions/_shared/http.ts:87-130, apps/core/functions/harness-processing/lifecycle.ts:29-64, apps/core/functions/_shared/webhook.ts:14-28 |

#### Summary

Lifecycle webhook URL validation may allow DNS-rebinding SSRF to private targets. Potential blind SSRF from the harness-processing Lambda to private/internal endpoints with lifecycle event JSON. The practical impact depends on Lambda network placement and reachable metadata/internal services; response bodies are not returned to the attacker, but timing/status and side effects may be observable.

#### Root Cause

The violated invariant is that `SSRF / destination validation bypass` controls must be enforced at the server-side boundary. The implementation lets An account user who can configure agent lifecycle webhooks controls the URL hostname and can point it at a domain that resolves publicly at validation time but privately at delivery time. reach fireWebhook signs the lifecycle event and calls fetch(config.url) from the server-side harness-processing runtime. because assertPublicHttpsUrl requires https and rejects literal private/internal hostnames, and delivery uses redirect: error, but the guard is a config-time hostname string check and explicitly does not catch DNS rebinding or DNS resolution to private addresses..

**Closest Control** — `apps/core/functions/_shared/http.ts:87-96`

This `closest_control` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Validate a user-configured outbound URL: https only, and the hostname must
 * not be a loopback/private/link-local address or an internal-looking name.
 * This is a config-time string check — it cannot catch DNS rebinding — so
 * callers performing the fetch should also pass `redirect: "error"`.
 */
export function assertPublicHttpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
```

**Webhook Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `webhook fetch sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

**Server Side Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `server_side_fetch_sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

#### Validation

Validation concluded `reportable` / survives `yes` by tracing the attacker source, missing or insufficient control, and sink.

Validation method: static_source_control_sink

**Closest Control** — `apps/core/functions/_shared/http.ts:87-96`

This `closest_control` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Validate a user-configured outbound URL: https only, and the hostname must
 * not be a loopback/private/link-local address or an internal-looking name.
 * This is a config-time string check — it cannot catch DNS rebinding — so
 * callers performing the fetch should also pass `redirect: "error"`.
 */
export function assertPublicHttpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
```

**Webhook Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `webhook fetch sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

**Server Side Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `server_side_fetch_sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

#### Dataflow

An account user who can configure agent lifecycle webhooks controls the URL hostname and can point it at a domain that resolves publicly at validation time but privately at delivery time. -\> assertPublicHttpsUrl requires https and rejects literal private/internal hostnames, and delivery uses redirect: error, but the guard is a config-time hostname string check and explicitly does not catch DNS rebinding or DNS resolution to private addresses. -\> fireWebhook signs the lifecycle event and calls fetch(config.url) from the server-side harness-processing runtime.

- **Source:** An account user who can configure agent lifecycle webhooks controls the URL hostname and can point it at a domain that resolves publicly at validation time but privately at delivery time.

- **Sink:** fireWebhook signs the lifecycle event and calls fetch(config.url) from the server-side harness-processing runtime.

- **Outcome:** Potential blind SSRF from the harness-processing Lambda to private/internal endpoints with lifecycle event JSON. The practical impact depends on Lambda network placement and reachable metadata/internal services; response bodies are not returned to the attacker, but timing/status and side effects may be observable.

**Closest Control** — `apps/core/functions/_shared/http.ts:87-96`

This `closest_control` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
/**
 * Validate a user-configured outbound URL: https only, and the hostname must
 * not be a loopback/private/link-local address or an internal-looking name.
 * This is a config-time string check — it cannot catch DNS rebinding — so
 * callers performing the fetch should also pass `redirect: "error"`.
 */
export function assertPublicHttpsUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
```

**Webhook Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `webhook fetch sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

**Server Side Fetch Sink** — `apps/core/functions/_shared/webhook.ts:14-23`

This `server_side_fetch_sink` location supports `BROODS-DS-007` by anchoring the source, missing control, or sink named in discovery and validation.

```typescript
export async function fireWebhook(config: WebhookConfig, payload: unknown): Promise<void> {
  // Re-checked at delivery (configs may predate validation); redirects are
  // refused so a public URL cannot 302 into a private address.
  assertPublicHttpsUrl(config.url, "webhook url");
  const body = JSON.stringify(payload);
  const signature = createWebhookSignature(config.secret, body);
  const response = await fetch(config.url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
```

#### Reachability

Attack-path analysis marked policy decision `report` with impact `medium` and likelihood `medium`.

- **Attacker:** The in-scope attacker described by the validation report and canonical threat model.

- **Entry point:** An account user who can configure agent lifecycle webhooks controls the URL hostname and can point it at a domain that resolves publicly at validation time but privately at delivery time.

- **Outcome:** Potential blind SSRF from the harness-processing Lambda to private/internal endpoints with lifecycle event JSON. The practical impact depends on Lambda network placement and reachable metadata/internal services; response bodies are not returned to the attacker, but timing/status and side effects may be observable.

#### Severity

**Low** — Attack-path analysis rated impact `medium` and likelihood `medium`. Potential blind SSRF from the harness-processing Lambda to private/internal endpoints with lifecycle event JSON. The practical impact depends on Lambda network placement and reachable metadata/internal services; response bodies are not returned to the attacker, but timing/status and side effects may be observable.

Severity would change if production deployment evidence materially changes reachability, if runtime reproduction disproves the source-to-sink path, or if additional cross-tenant/crown-jewel impact is demonstrated.

#### Remediation

Resolve and pin outbound destinations at request time, reject private/link-local/metadata addresses after DNS resolution, and re-check redirects or transport-level target addresses before connecting.

Tests:
- Add URL validation tests for DNS rebinding, private CIDRs, metadata addresses, IPv6, and redirect behavior.

Preventive controls:
- Keep authorization, destination, and sandbox controls in shared server-side helpers with negative regression tests.
- Add security review checks for new runtime-key, deploy-key, webhook, archive, and sandbox entry points.

## Reviewed Surfaces

| Surface | Risk Area | Outcome | Notes |
| --- | --- | --- | --- |
| Org members can reveal plaintext environment variables | Authorization bypass / secret exposure | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-001/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-001/validation_report.md, artifacts/05_findings/BROODS-DS-001/attack_path_analysis_report.md |
| Org members can create, overwrite, or delete environment variables used by agents and sandboxes | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-002/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-002/validation_report.md, artifacts/05_findings/BROODS-DS-002/attack_path_analysis_report.md |
| Org members can reveal the environment runtime API key | Authorization bypass / secret exposure | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-003/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-003/validation_report.md, artifacts/05_findings/BROODS-DS-003/attack_path_analysis_report.md |
| Environment runtime keys can invoke public agents outside their project or environment scope | Authorization bypass / IDOR | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-004/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-004/validation_report.md, artifacts/05_findings/BROODS-DS-004/attack_path_analysis_report.md |
| Environment runtime keys can poll async status results for other account agents | Authorization bypass / IDOR | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-005/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-005/validation_report.md, artifacts/05_findings/BROODS-DS-005/attack_path_analysis_report.md |
| Deployment runtime keys can manage cron jobs and schedule private agent runs | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-006/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-006/validation_report.md, artifacts/05_findings/BROODS-DS-006/attack_path_analysis_report.md |
| Lifecycle webhook URL validation may allow DNS-rebinding SSRF to private targets | SSRF / destination validation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-007/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-007/validation_report.md, artifacts/05_findings/BROODS-DS-007/attack_path_analysis_report.md |
| Workspace-backed bash restriction can be bypassed through heredoc body stripping | Sandbox or workspace isolation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-008/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-008/validation_report.md, artifacts/05_findings/BROODS-DS-008/attack_path_analysis_report.md |
| GitHub skill archive extraction happens before archive-member containment is enforced | Authorization bypass / object scope | Rejected | Validated as suppressed and attack-path decision was ignore. Evidence: artifacts/05_findings/BROODS-DS-009/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-009/validation_report.md, artifacts/05_findings/BROODS-DS-009/attack_path_analysis_report.md |
| Restricted Kubernetes sandbox network policy allows DNS egress to any destination | Network policy bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-010/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-010/validation_report.md, artifacts/05_findings/BROODS-DS-010/attack_path_analysis_report.md |
| Kubernetes S3-mounted workspace sandboxes run agent-controlled code in privileged root pods | Sandbox or workspace isolation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-011/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-011/validation_report.md, artifacts/05_findings/BROODS-DS-011/attack_path_analysis_report.md |
| GitHub skill imports extract archives before enforcing bundle size limits | Unsafe archive import resource consumption | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-012/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-012/validation_report.md, artifacts/05_findings/BROODS-DS-012/attack_path_analysis_report.md |
| Project members can manage outbound agent webhooks and read webhook signing secrets | Authorization bypass / secret exposure | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-013/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-013/validation_report.md, artifacts/05_findings/BROODS-DS-013/attack_path_analysis_report.md |
| Scoped deploy keys can replace account-wide skill bundles through service-token sync | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-014/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-014/validation_report.md, artifacts/05_findings/BROODS-DS-014/attack_path_analysis_report.md |
| Scoped deploy keys can update or prune account-wide custom tools through service-token sync | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-015/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-015/validation_report.md, artifacts/05_findings/BROODS-DS-015/attack_path_analysis_report.md |
| Scoped deploy-key cron sync can update account-wide cron jobs by name | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-016/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-016/validation_report.md, artifacts/05_findings/BROODS-DS-016/attack_path_analysis_report.md |
| Canvas and CLI sandbox config writes bypass Kubernetes option validation | Sandbox or workspace isolation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-017/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-017/validation_report.md, artifacts/05_findings/BROODS-DS-017/attack_path_analysis_report.md |
| Model provider baseURL validation may allow DNS-to-private SSRF through AI SDK clients | SSRF / destination validation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-018/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-018/validation_report.md, artifacts/05_findings/BROODS-DS-018/attack_path_analysis_report.md |
| Workspace bash confinement can be bypassed through runtime path construction | Sandbox or workspace isolation bypass | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-019/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-019/validation_report.md, artifacts/05_findings/BROODS-DS-019/attack_path_analysis_report.md |
| Shared service token can act on arbitrary X-Account-Id scopes | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-020/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-020/validation_report.md, artifacts/05_findings/BROODS-DS-020/attack_path_analysis_report.md |
| Runtime API keys are placed in WebSocket URL query strings | Credential exposure in URL | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-021/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-021/validation_report.md, artifacts/05_findings/BROODS-DS-021/attack_path_analysis_report.md |
| Public runtime-key requests can inject one-turn system prompts and provider options | Authorization bypass / object scope | Rejected | Validated as reportable and attack-path decision was ignore. Evidence: artifacts/05_findings/BROODS-DS-022/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-022/validation_report.md, artifacts/05_findings/BROODS-DS-022/attack_path_analysis_report.md |
| Scoped deploy and CLI tokens can reveal environment secrets and runtime keys | Authorization bypass / secret exposure | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-023/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-023/validation_report.md, artifacts/05_findings/BROODS-DS-023/attack_path_analysis_report.md |
| Project creator authId bypass ignores current org membership and role | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-024/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-024/validation_report.md, artifacts/05_findings/BROODS-DS-024/attack_path_analysis_report.md |
| Long-lived CLI login tokens are not revalidated against current org admin membership | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-025/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-025/validation_report.md, artifacts/05_findings/BROODS-DS-025/attack_path_analysis_report.md |
| Environment creation and production initialization allow member-level cloning and promotion | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-026/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-026/validation_report.md, artifacts/05_findings/BROODS-DS-026/attack_path_analysis_report.md |
| Custom environment names are interpolated into Loki and Tempo backfill queries | Observability query injection | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-027/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-027/validation_report.md, artifacts/05_findings/BROODS-DS-027/attack_path_analysis_report.md |
| CLI browser bridge redirects freshly minted login codes to any localhost callback | Open redirect / callback binding | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-028/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-028/validation_report.md, artifacts/05_findings/BROODS-DS-028/attack_path_analysis_report.md |
| Runtime-key direct API conversation namespaces are caller-controlled without caller binding | Authorization bypass / IDOR | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-029/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-029/validation_report.md, artifacts/05_findings/BROODS-DS-029/attack_path_analysis_report.md |
| E2B workspace sandboxes execute without applying workspace namespace or cwd | Authorization bypass / object scope | Rejected | Validated as reportable and attack-path decision was ignore. Evidence: artifacts/05_findings/BROODS-DS-030/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-030/validation_report.md, artifacts/05_findings/BROODS-DS-030/attack_path_analysis_report.md |
| Endpoint runtime keys can read observability for every endpoint in the same environment | Authorization bypass / object scope | Reported | Validated as reportable and attack-path decision was report. Evidence: artifacts/05_findings/BROODS-DS-031/candidate_ledger.jsonl, artifacts/05_findings/BROODS-DS-031/validation_report.md, artifacts/05_findings/BROODS-DS-031/attack_path_analysis_report.md |

## Open Questions And Follow Up

- Which high-severity findings remain exploitable in the deployed production topology?
  - Follow-up prompt: Using revision bb20f2389df0e115b6087cd76d2bac095c991498, run live validation for the high-severity Broods findings against a staging environment with Convex, account-manage Lambda, EventBridge, and Kubernetes configured.
- Can the SSRF and observability-query findings reach sensitive internal targets in production?
  - Follow-up prompt: Using revision bb20f2389df0e115b6087cd76d2bac095c991498, validate Broods webhook/model-provider URL handling and Loki/Tempo query parsing against production-equivalent egress and observability backends.
