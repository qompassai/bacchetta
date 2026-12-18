# HIPAA applicability — bacchetta

- **Scope:** this doc is descriptive only; it changes no code and
  makes no compliance claim about any deployment. It is an
  applicability analysis for readers evaluating bacchetta in an
  environment that handles protected health information (PHI) —
  not legal advice. Whether a given deployment is HIPAA-compliant
  depends on that deployment's own risk analysis, contracts, and
  configuration.
- **Source of record:** Anthropic, "API and data retention"
  (Claude Platform Docs), HIPAA readiness section —
  <https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#hipaa-readiness>,
  read 2026-12-18. Quotations below are that page's wording.
  Anthropic's own caveat governs everything here: "Your signed
  BAA is the official source of truth for which features are
  covered."

## Where bacchetta sits relative to Anthropic

Bacchetta is an MCP-over-stdio server. It runs in the operator's
own environment, against the operator's own devices and MDM
infrastructure; Anthropic operates no part of it and receives
nothing from it directly. Anthropic's data-handling arrangements
become relevant only at the seam where a Claude client drives
bacchetta: the client sends bacchetta's tool definitions, the
model's tool-call arguments, and bacchetta's tool results to the
Claude API as part of the conversation. On Anthropic's page, PHI
"typically appears in message content (prompts and Claude's
responses), attached files (images, PDFs), and file names or
metadata associated with message content" — tool results returned
into a conversation are message content in that sense.

## What data bacchetta handles

- **Inventory and diagnostics:** device identifiers and state
  (platform, serial/UDID-class identifiers, hostnames, enrolment
  state, diagnostic output) across Android, Windows, and iOS.
- **Mutations, all behind the operator-approval gate:** package
  install/update, reboot.
- **MDM:** check-in traffic, the command queue, SCEP device
  identity material, APNs push.
- **Registry:** asset records and custody — which identified
  person holds which asset, lifecycle state, licence seats, kits,
  alerts.

None of this is PHI by itself. PHI is "any individually
identifiable health information": bacchetta output becomes PHI
only when, in a given deployment, it identifies an individual
*and* relates to that individual's health care — for example a
custody or inventory record that ties a named patient to a
device used in their care. The same output in a general IT fleet
is ordinary operational data. The classification is the
deployment's to make; this doc's point is narrower: *if* any of
it is PHI in your deployment, the sections below are the terms
on which the Claude side of the seam is and is not covered.

## What Anthropic's HIPAA readiness is

"The Claude API supports HIPAA-ready integrations for
organizations that handle protected health information (PHI).
With a signed BAA and a HIPAA-enabled organization, you can use
supported API features to process PHI while supporting your
organization's HIPAA compliance."

Per the page, HIPAA readiness:

- applies to the **Claude API** (`api.anthropic.com`) "for
  eligible features listed in the feature eligibility table",
  and to the eligible features of Claude Platform on AWS,
  Claude Models on Google Cloud (Anthropic managed), and
  Claude in Microsoft Foundry;
- "applies a broader set of privacy and security safeguards
  than ZDR (encryption, access controls, and audit logging
  that protect PHI throughout its lifecycle) rather than
  requiring immediate deletion" — "If your organization
  handles PHI, HIPAA readiness is the arrangement to use; you
  do not also need ZDR";
- is set up by an eligible organization executing Anthropic's
  BAA (self-serve in the Claude Console with the standard BAA,
  or a negotiated BAA via the account team) and enabling HIPAA
  readiness for that organization. Enablement is per
  organization, and once enabled the configuration is
  permanent: "An administrator can't disable it." HIPAA
  readiness "is enforced at the organization level. If you
  need both HIPAA-ready and general-purpose API access, use
  separate organizations for each."

Legacy zero data retention (Legacy ZDR) is a separate
arrangement on the same page — no storage of prompts or
responses at rest after the response returns, enabled per
organization by Anthropic on request. It is not a substitute
for the BAA where PHI is concerned: "ZDR eligibility is not
the same as coverage under your BAA… a request that succeeds
isn't proof of coverage."

## What it does not cover — the limits that matter here

From the page's "What HIPAA readiness does not cover" list and
its feature eligibility table:

1. **Claude Code.** "Claude Code is not covered under HIPAA
   readiness." Driving bacchetta from Claude Code — however the
   underlying API organization is configured — is outside this
   arrangement.
2. **The API's MCP connector.** The feature eligibility table
   marks the **MCP connector** (`/v1/messages` with
   `mcp_servers`) HIPAA eligible: **No**, with "Data retained
   according to standard policy." **MCP tunnels** are likewise
   **No**. Reaching bacchetta through Anthropic's hosted MCP
   connector is not a covered path. (Bacchetta's own transport
   is local stdio, not the connector; the distinction matters
   and is easy to lose.)
3. **Client-side tools sit outside the arrangement.** Bacchetta
   driven by a local client is, in the page's taxonomy, a
   client-side tool: it runs in your environment, not
   Anthropic's. The page's rule for such tools: "Client-side
   tools whose Details column in the feature eligibility table
   says they are not blocked are accepted but remain outside
   HIPAA readiness." A request that includes them is not
   blocked — and not covered. What the BAA covers is the
   API-side processing of eligible features, including the
   message content (tool results included) that the client
   sends through them.
4. **Third-party integrations.** Not covered: "Data processed
   by external tools or services connected to your
   application." Bacchetta, its device backends, and the MDM
   infrastructure are the operator's own systems; Anthropic's
   BAA does not extend to them, and their handling of the same
   data is governed by the operator's own agreements and
   safeguards.
5. **Consumer products and the Console.** Claude Free, Pro,
   Max, and Ultra plans are not covered, and "processing PHI
   through the Console is not covered" (enabling HIPAA
   readiness *from* Console settings is supported).
6. **Beta features.** "Features in beta are generally not
   covered under the BAA unless explicitly listed as eligible
   in the feature eligibility table."
7. **Partner-operated platforms.** Claude Models on Google
   Cloud (Google managed) and Amazon Bedrock are outside this
   page's arrangement; their own compliance documentation
   governs there.
8. **Retention regardless of arrangement.** "Even with ZDR or
   HIPAA arrangements in place, Anthropic may retain data
   where required by law or where it has been flagged by
   Anthropic's automated trust and safety systems… for up to
   2 years."

Two further obligations the page puts on the customer:

- **Schemas are not protected the way content is.** For
  structured outputs and strict tool use, schemas are compiled
  and "cached separately from message content. These cached
  schemas do not receive the same PHI protections as prompts
  and responses. **Do not include PHI in JSON schema
  definitions**" — property names, `enum`, `const`, and
  `pattern` values included. Bacchetta's tool input schemas
  are static definitions and carry no device or personal data;
  keep them that way — never generate a schema from live
  inventory.
- **The API enforces eligibility, partially.** A HIPAA-enabled
  organization that sends a request including a non-eligible
  feature gets a `400` error naming the feature — except for
  the client-side tools in point 3, which are accepted. A
  successful request is therefore not evidence that everything
  in it was covered.

## Preconditions, stated as preconditions

Nothing above applies to a deployment unless all of the
following hold. These are preconditions to verify, not
assurances this project can give:

1. The operating organization is an eligible organization
   under Anthropic's Commercial Terms, with a BAA executed
   with Anthropic (standard BAA via the Console, or a
   negotiated BAA) **and** HIPAA readiness enabled for the
   specific organization whose API keys are in use —
   enablement does not extend automatically to other
   organizations under the same account.
2. The Claude surface in use is a covered one (Claude API, or
   the Anthropic-managed cloud surfaces above) — not a
   consumer plan, not the Console, and not Claude Code.
3. Every API feature used on the PHI-bearing path is eligible
   in the feature eligibility table and covered by the signed
   BAA — in particular, not the MCP connector and not MCP
   tunnels.
4. No PHI is placed in JSON schema definitions, file names,
   or other metadata the page excludes from PHI protections.
5. The operator's own side — bacchetta itself, its host, the
   device backends, and the MDM stack — is covered by the
   operator's own HIPAA programme (risk analysis, safeguards,
   and BAAs with its own subprocessors where applicable).
   Anthropic's readiness says nothing about that side, and
   bacchetta's operator-approval gate is an access-control
   feature, not a compliance certification.

## Bottom line

Bacchetta can sit behind a HIPAA-ready Claude API integration
only in the narrow shape above: an eligible organization, a
signed BAA, HIPAA readiness enabled, a covered surface, and
eligible features only — with bacchetta itself remaining the
operator's own system throughout. The two exclusions a reader
is most likely to trip over are Claude Code and the MCP
connector: both are natural ways to drive an MCP server, and
the page places both outside HIPAA readiness.
