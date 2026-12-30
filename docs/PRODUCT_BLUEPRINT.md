# AIDF product roadmap

## The job to test

A publisher wants a person and an agent to use the same report. The person reads the pages. The agent checks the publisher against an independently provisioned public key, verifies the structured layers, and locates the fields supporting an answer. The publisher can distribute one PDF using existing document channels. Readers that discard associated files during export or re-save can break the workflow.

Start with publisher-authored reports. The author can supply the source table, units, arithmetic and citations when generating the pages. Importing a third-party PDF adds a separate extraction and review step. Retain the original copy and record what the reviewer accepted.

## First pilot

Use synthetic orders or a cleared internal report in an isolated library. Give the reviewer and agent separate accounts. The reviewer compares the pages and data, checks signer identity and records the accepted digest. The agent can read approved copies through a [restricted MCP server](PRODUCTION_READINESS.md). Keep financial transactions, changes to permissions and messages to third parties under separate approval.

Compare the workflow with the team's current process on the same held-out documents. Count field errors, time spent reviewing, citation errors, questions with no answer, unexpected disclosures and changed files. Record results by document type. Track conversion and retrieval errors independently so that a ranking improvement cannot hide an incorrect extraction.

## Release sequence

These are targets. See [measured results and remaining work](RELEASE_EVIDENCE.md) for each decision.

| Target | Product decision | Evidence to collect |
|---|---|---|
| v0.5 | Can two operators safely exchange a reviewed document? | Cross-reader verification, controlled access, revocation, backups and restore drills |
| v0.6 | Can reviewers locate and correct imported fields? | [Page geometry and OCR](LAYOUT.md), accuracy on labeled scans, tables and mixed-language documents |
| v0.7 | Does a learned model improve retrieval enough to justify its cost? | [Local retrieval](RETRIEVAL.md), relevance, rejection of irrelevant questions, memory use and latency |
| v0.8 | Which providers and formats can the team support? | [Managed content keys](ENTERPRISE.md), provider-specific access logs, outage recovery, independent file validation |
| v1.0 | Can an operator accept responsibility for this exact build? | External security review and retest, supported reader matrix, monitored rollout and tested rollback |

## Boundaries for pilots

| Risk | Present control | Remaining decision |
|---|---|---|
| Pages and attached values disagree | Signed source prefix for new wraps, text and number comparison, optional source boxes | A reviewer must check important values and page appearance. |
| Instructions inside a file | Trust labels, pattern warnings and selected MCP policy checks | The host controls tool execution, network access and model use. |
| Disclosure during redaction | Rebuild and sign a new copy with tagged data removed | Check duplicate values, metadata, old copies and untagged fields before sharing. |
| Unrecognized signer or later revision | Independent signer list and whole-file approvals | Record the last accepted version outside the file. Stop the reader on revocation. |
| Provider outage or key loss | Managed content-key wrapping, separate lock signer and application-level recovery tests | Prove recovery and access boundaries for each deployment. |

## Longer-term opportunities

Once the pilot meets its acceptance criteria, evaluate publisher integrations for contracts, engineering specifications and operating manuals. Hardware-backed signing, multi-party approvals, a conforming archival exporter and direct cloud connectors each need separate implementation and qualification. The current [security model](../SECURITY.md) defines the limits of the beta.
